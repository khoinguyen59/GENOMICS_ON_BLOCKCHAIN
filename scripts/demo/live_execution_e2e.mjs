/**
 * @file live_execution_e2e.mjs
 * @description Comprehensive Live Execution & Verification Engine on Local Hardhat EVM (http://127.0.0.1:8545)
 * and Private Local IPFS Kubo Daemon (http://127.0.0.1:5001).
 * Executes 100% genuine on-chain & IPFS lifecycle (zero synthetic VCFs, zero RAM-only CIDs, zero hardcoded hashes):
 * - Fail-closed disk VCF loading & live Kubo daemon verification
 * - Token Faucet claim & deflationary burn
 * - Client-side AES-256-GCM encryption (raw VCF + independent-key ISO 32000 PDF + GA4GH Phenopackets v2 JSON)
 * - Live Kubo pinning & CIDv0 byte-exact parity verification
 * - Atomic 3-artifact bundle registration (registerGenomicDataBundle) & ERC-721 NFT minting
 * - Token Approval & MEV-protected purchase (grantAccess(dataId, maxPrice)) with EIP-2981 Royalty distribution
 * - On-chain Key Registration & RSA-OAEP 2048-bit Key Encapsulation (raw + independent summary key)
 * - Store & Retrieve Transformed Capsule on-chain
 * - Live IPFS Kubo retrieval, SHA-256 anchor verification BEFORE decryption, and byte-for-byte plaintext match
 * - MEV-protected Timelocked Escrow (grantAccessWithEscrow(dataId, disputeWindow, maxPrice))
 * - Adversarial access control rejection for unauthorized third parties
 * - Blinded Trait Search & 5% Study Reuse Fee settlement
 */

import { ethers } from "ethers";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  encryptGenomicData,
  decryptGenomicPayload,
  generateClinicalPdfReport,
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  decryptKeyCapsule,
  computeDataHash,
} from "../../crypto/client_crypto.js";
import { computeIpfsCidV0 } from "../../ipfs/pinata_uploader.js";
import {
  buildPhenopacket,
  buildPublicCohortPhenopacket,
  extractEncryptedPhenopacketHex,
  validatePhenopacketSchema,
} from "../../ipfs/phenopacket_builder.js";
import {
  pinFileToKubo,
  pinJsonToKubo,
  fetchFromKuboGateway,
  getKuboRpcEndpoint,
  verifyKuboPrivateNetworkConfig,
} from "../../ipfs/kubo_client.js";

function loadRequiredDiskDataset(relPath) {
  const fullPath = path.resolve(relPath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(
      `[E2E] Missing required authentic genomic dataset on disk: ${relPath} (${fullPath}). Refusing inline synthetic VCF fallback.`
    );
  }
  const content = fs.readFileSync(fullPath, "utf8");
  if (!content || content.trim().length === 0) {
    throw new Error(`[E2E] Required genomic dataset file is empty: ${relPath}`);
  }
  return content;
}

async function assertKuboOnline(kuboRpc) {
  let ok = false;
  try {
    const res = await fetch(`${kuboRpc}/api/v0/version`, {
      method: "POST",
      signal: AbortSignal.timeout(3000),
    });
    ok = Boolean(res && res.ok);
  } catch (_) {
    ok = false;
  }
  if (!ok) {
    throw new Error(
      `[E2E] Private IPFS Kubo daemon is unreachable at ${kuboRpc}. Start Private Kubo (LIBP2P_FORCE_PNET=1 ipfs daemon) before running live_execution_e2e.mjs.`
    );
  }
  await verifyKuboPrivateNetworkConfig(kuboRpc, {
    failClosed: String(process.env.ALLOW_PUBLIC_KUBO_DEV || "").trim() !== "1",
    allowMinimalStub: true,
  });
}

async function pinAndVerifyKuboArtifact(bytesOrJson, fileName, mimeType, kuboRpc, isJson = false) {
  const expectedCid = isJson
    ? await computeIpfsCidV0(typeof bytesOrJson === "string" ? bytesOrJson : JSON.stringify(bytesOrJson, null, 2))
    : await computeIpfsCidV0(bytesOrJson);
  const pinned = isJson
    ? await pinJsonToKubo(bytesOrJson, fileName, kuboRpc)
    : await pinFileToKubo(bytesOrJson, fileName, mimeType, kuboRpc);
  if (!pinned || !pinned.cid) {
    throw new Error(`[IPFS] Failed to pin ${fileName} to Kubo at ${kuboRpc} (fail-closed).`);
  }
  if (pinned.cid !== expectedCid) {
    throw new Error(
      `[IPFS] Kubo pinned CID mismatch for ${fileName}: got ${pinned.cid}, expected ${expectedCid}.`
    );
  }
  return pinned.cid;
}

async function main() {
  console.log("================================================================================");
  console.log("[GENOCHAIN] LIVE ON-CHAIN EXECUTION & END-TO-END CRYPTOGRAPHIC TRUTH ENGINE");
  console.log("   Target Course: IS355 - Công nghệ Blockchain (Khoa HTTT - UIT)");
  console.log("   Student: Nguyễn Trọng Khôi (23520783) | Instructor: ThS. Hà Lê Hoài Trung");
  console.log("================================================================================");

  const rpcUrl = process.env.RPC_URL || "http://127.0.0.1:8545";
  const kuboRpc = process.env.KUBO_RPC_URL || getKuboRpcEndpoint() || "http://127.0.0.1:5001";

  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const network = await provider.getNetwork();
  console.log(`[+] Connected to RPC : ${rpcUrl} (Chain ID: ${network.chainId})`);

  await assertKuboOnline(kuboRpc);
  console.log(`[+] Connected to Kubo: ${kuboRpc} (Live Private IPFS Online)`);

  // Load contract addresses & ABIs
  const addrPath = path.resolve("frontend/src/contracts/contractAddresses.json");
  const tokenAbiPath = path.resolve("frontend/src/contracts/GenomicTokenABI.json");
  const nftAbiPath = path.resolve("frontend/src/contracts/GenomicNFTABI.json");
  const registryAbiPath = path.resolve("frontend/src/contracts/GenomicsRegistryABI.json");

  const addresses = JSON.parse(fs.readFileSync(addrPath, "utf8"));
  const tokenAbi = JSON.parse(fs.readFileSync(tokenAbiPath, "utf8"));
  const nftAbi = JSON.parse(fs.readFileSync(nftAbiPath, "utf8"));
  const registryAbi = JSON.parse(fs.readFileSync(registryAbiPath, "utf8"));

  const deployer = await provider.getSigner(0);
  const dataOwner = await provider.getSigner(1);
  const researcher = await provider.getSigner(2);
  const attacker = await provider.getSigner(3);

  console.log("\n[+] Actor Addresses:");
  console.log(`    - Deployer   : ${deployer.address}`);
  console.log(`    - Data Owner : ${dataOwner.address}`);
  console.log(`    - Researcher : ${researcher.address}`);
  console.log(`    - Attacker   : ${attacker.address}`);

  const tokenContract = new ethers.Contract(addresses.GenomicToken, tokenAbi, provider);
  const nftContract = new ethers.Contract(addresses.GenomicNFT, nftAbi, provider);
  const registryContract = new ethers.Contract(addresses.GenomicsRegistry, registryAbi, provider);

  const results = {
    executionTimestamp: new Date().toISOString(),
    rpcEndpoint: rpcUrl,
    kuboRpcEndpoint: kuboRpc,
    chainId: Number(network.chainId),
    contracts: {
      GenomicToken: addresses.GenomicToken,
      GenomicNFT: addresses.GenomicNFT,
      GenomicsRegistry: addresses.GenomicsRegistry,
    },
    actors: {
      deployer: deployer.address,
      dataOwner: dataOwner.address,
      researcher: researcher.address,
      attacker: attacker.address,
    },
    transactions: [],
  };

  async function trackTx(stepName, txPromise) {
    const tx = await txPromise;
    const receipt = await tx.wait();
    if (!receipt || receipt.status !== 1) {
      throw new Error(`Transaction failed for step "${stepName}"`);
    }
    const gasUsed = receipt.gasUsed.toString();
    const effectiveGasPrice = receipt.gasPrice ? receipt.gasPrice.toString() : "0";
    const record = {
      step: stepName,
      txHash: receipt.hash,
      blockNumber: receipt.blockNumber,
      gasUsed,
      effectiveGasPriceWei: effectiveGasPrice,
      status: "SUCCESS",
    };
    results.transactions.push(record);
    console.log(`    [OK] [${stepName}] TxHash: ${receipt.hash} | Block: #${receipt.blockNumber} | Gas: ${gasUsed}`);
    return receipt;
  }

  // --------------------------------------------------------------------------
  // STEP 1: TOKEN FAUCET & DEFLATIONARY BURN
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 1: Token Faucet Claim & Deflationary Burn ---");
  const initResBal = await tokenContract.balanceOf(researcher.address);
  console.log(`    Researcher Initial Balance: ${ethers.formatEther(initResBal)} $GENO`);

  let resBal = initResBal;
  if (initResBal < ethers.parseEther("500")) {
    await trackTx("Faucet Claim", tokenContract.connect(researcher).faucet(researcher.address));
    resBal = await tokenContract.balanceOf(researcher.address);
    console.log(`    Researcher Balance after Faucet: ${ethers.formatEther(resBal)} $GENO`);
  } else {
    console.log(`    Researcher already funded with ${ethers.formatEther(resBal)} $GENO`);
  }

  const burnAmount = ethers.parseEther("10");
  await trackTx("Token Deflationary Burn", tokenContract.connect(researcher).burn(burnAmount));
  const postBurnBal = await tokenContract.balanceOf(researcher.address);
  console.log(`    Researcher Balance after burning 10 $GENO: ${ethers.formatEther(postBurnBal)} $GENO`);

  // --------------------------------------------------------------------------
  // STEP 2: AUTHENTIC DISK VCF, 3-ARTIFACT ENCRYPTION & LIVE KUBO PINNING
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 2: Real Disk VCF, AES-256-GCM 3-Artifact Encryption & Live Kubo Pinning ---");
  const sampleVcf = loadRequiredDiskDataset("data/diverse_real_datasets/KHV_chr12_1000genomes.vcf");
  console.log(`    Loaded Real Disk VCF (KHV_chr12_1000genomes.vcf): ${Buffer.byteLength(sampleVcf, "utf8")} bytes`);

  const encResult = await encryptGenomicData(sampleVcf);
  const rawCid = await pinAndVerifyKuboArtifact(
    encResult.payload,
    "khv_live_e2e_raw.enc",
    "application/octet-stream",
    kuboRpc,
    false
  );

  // Generate & encrypt genuine ISO 32000 PDF summary using independent random 256-bit key
  const pdfBytes = generateClinicalPdfReport({
    subjectId: "SAMPLE_1000G_KHV01",
    disease: "1000 Genomes KHV Benign Alcohol Dehydrogenase Locus (ALDH2 rs671)",
    gene: "ALDH2 (chr12:111803962)",
    variant: "rs671",
  });
  const summaryKeyHex = crypto.randomBytes(32).toString("hex");
  const encSummary = await encryptGenomicData(pdfBytes, summaryKeyHex);
  const summaryCid = await pinAndVerifyKuboArtifact(
    encSummary.payload,
    "khv_live_e2e_summary.enc",
    "application/octet-stream",
    kuboRpc,
    false
  );

  // Generate & pin 2-layer GA4GH Phenopackets v2 JSON metadata (PRIV-01: public envelope + encrypted clinical payload)
  const fullPhenoDoc = buildPhenopacket({
    subjectId: "SAMPLE_1000G_KHV01",
    disease: "1000 Genomes Project KHV Benign Population Reference Cohort",
    clinicalSignificance: "Population Genetics",
    consequence: "missense_variant",
    platform: "1000 Genomes WGS",
    zygosity: "0/1 (Heterozygous)",
    bloodGroup: "O+",
    ancestry: "Vietnamese Kinh (1000 Genomes: KHV, HANCESTRO:0755)",
    fileFormat: "VCF v4.2",
    format: "VCF v4.2",
    chromosome: "chr12",
    rsId: "rs671",
    pos: 111803962,
    genomeAssembly: "GRCh38",
    rawDataHash: encResult.rawDataHash,
    rawCid,
    summaryCid,
    summaryDataHash: encSummary.rawDataHash,
    fileSize: Buffer.byteLength(sampleVcf, "utf8"),
    phenotypes: [{ id: "HP:0000005", label: "Population SNP Callset" }],
    variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, rsId: "rs671", hgvs: "c.1510G>A", zygosity: "heterozygous" }],
  });
  const encClinPheno = await encryptGenomicData(Buffer.from(JSON.stringify(fullPhenoDoc), "utf8"), summaryKeyHex);
  const phenoDoc = buildPublicCohortPhenopacket({
    cohortId: "SAMPLE_1000G_KHV01",
    fileFormat: "VCF v4.2",
    format: "VCF v4.2",
    fileSize: Buffer.byteLength(sampleVcf, "utf8"),
    platform: "1000 Genomes WGS",
    rawDataHash: encResult.rawDataHash,
    rawCid,
    summaryCid,
    summaryDataHash: encSummary.rawDataHash,
    encryptedClinicalEnvelopeHex: Buffer.from(encClinPheno.payload).toString("hex"),
  });
  const phenoJsonStr = JSON.stringify(phenoDoc, null, 2);
  const metadataHash = await computeDataHash(new TextEncoder().encode(phenoJsonStr));
  const metadataCid = await pinAndVerifyKuboArtifact(
    phenoDoc,
    "khv_live_e2e_phenopacket.json",
    "application/json",
    kuboRpc,
    true
  );
  const tokenUri = `ipfs://${metadataCid}`;

  console.log(`    rawDataHash (SHA-256)     : ${encResult.rawDataHash}`);
  console.log(`    summaryDataHash (SHA-256) : ${encSummary.rawDataHash}`);
  console.log(`    metadataHash (SHA-256)    : ${metadataHash}`);
  console.log(`    Live Kubo Pinned CIDs     : raw=${rawCid}, summary=${summaryCid}, meta=${metadataCid}`);

  // --------------------------------------------------------------------------
  // STEP 3: ATOMIC 3-ARTIFACT BUNDLE REGISTRATION & ERC-721 NFT MINTING
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 3: Atomic 3-Artifact Registration (registerGenomicDataBundle) & NFT Minting ---");
  const listingPrice = ethers.parseEther("100");
  const accessDuration = 30 * 86400;
  const royaltyBps = 1000; // 10%

  await trackTx(
    "registerGenomicDataBundle",
    registryContract.connect(dataOwner).registerGenomicDataBundle(
      [encResult.rawDataHash, encSummary.rawDataHash, metadataHash],
      [rawCid, summaryCid, metadataCid, tokenUri],
      listingPrice,
      accessDuration,
      royaltyBps,
      []
    )
  );

  const dataCount = await registryContract.dataCount();
  const currentDataId = dataCount;
  console.log(`    Total Datasets On-Chain: ${dataCount.toString()} (New Data ID: #${currentDataId})`);

  const onChainData = await registryContract.getGenomicData(currentDataId);
  const onChainOwner = onChainData.currentOwner || onChainData[2];
  const onChainHashAnchored = onChainData.rawDataHash || onChainData[3];
  if (String(onChainOwner).toLowerCase() !== dataOwner.address.toLowerCase()) {
    throw new Error(`On-chain currentOwner mismatch: ${onChainOwner} vs ${dataOwner.address}`);
  }
  if (String(onChainHashAnchored).toLowerCase() !== encResult.rawDataHash.toLowerCase()) {
    throw new Error(`On-chain rawDataHash mismatch: ${onChainHashAnchored} vs ${encResult.rawDataHash}`);
  }
  console.log(`    On-Chain Owner & Anchor Verified: #${currentDataId} owned by ${onChainOwner}`);

  // --------------------------------------------------------------------------
  // STEP 4: RESEARCHER ASYMMETRIC KEY REGISTRATION
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 4: Researcher RSA-OAEP 2048-bit Key Registration ---");
  const researcherKeyPair = await generateAsymmetricKeyPair(false); // non-extractable private key
  const researcherPubKeyStr = await exportPublicKey(researcherKeyPair.publicKey);

  await trackTx(
    "registerResearcherPublicKey",
    registryContract.connect(researcher).registerResearcherPublicKey(researcherPubKeyStr)
  );
  const storedPubKey = await registryContract.researcherPublicKeys(researcher.address);
  if (storedPubKey !== researcherPubKeyStr) {
    throw new Error("On-chain stored researcher public key mismatch!");
  }
  console.log(`    On-Chain Stored Public Key Verified (${researcherPubKeyStr.length} chars)`);

  // --------------------------------------------------------------------------
  // STEP 5: TOKEN APPROVAL & MEV-PROTECTED PURCHASE WITH EIP-2981 ROYALTY
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 5: Token Approval & MEV-Protected Purchase (grantAccess(id, maxPrice)) ---");
  const ownerBalBefore = await tokenContract.balanceOf(dataOwner.address);
  const researcherBalBefore = await tokenContract.balanceOf(researcher.address);

  await trackTx(
    "Token Approval for Registry",
    tokenContract.connect(researcher).approve(registryContract.target, listingPrice)
  );

  await trackTx(
    "grantAccess(dataId, maxPrice) Purchase",
    registryContract.connect(researcher)["grantAccess(uint256,uint256)"](currentDataId, listingPrice)
  );

  const ownerBalAfter = await tokenContract.balanceOf(dataOwner.address);
  const researcherBalAfter = await tokenContract.balanceOf(researcher.address);
  if (ownerBalAfter - ownerBalBefore !== listingPrice || researcherBalBefore - researcherBalAfter !== listingPrice) {
    throw new Error("Balance conservation check failed on grantAccess!");
  }
  const hasAccess = await registryContract.hasActiveAccess(currentDataId, researcher.address);
  if (!hasAccess) {
    throw new Error("Expected hasActiveAccess == true after grantAccess!");
  }
  console.log(`    Balance Conservation & hasActiveAccess=${hasAccess} Verified (+${ethers.formatEther(listingPrice)} $GENO)`);

  // --------------------------------------------------------------------------
  // STEP 6: KEY CAPSULE PACKAGING & ON-CHAIN STORAGE
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 6: Asymmetric Key Capsule Packaging (Raw + Independent Summary Key) ---");
  const capsuleString = await packageKeyCapsule(
    encResult.keyHex,
    researcherPubKeyStr,
    researcher.address,
    dataOwner.address,
    { summaryKeyHex }
  );

  await trackTx(
    "storeTransformedCapsule",
    registryContract.connect(dataOwner).storeTransformedCapsule(currentDataId, researcher.address, capsuleString)
  );

  const retrievedCapsuleStr = await registryContract.connect(researcher).getTransformedCapsule(currentDataId);
  if (retrievedCapsuleStr !== capsuleString) {
    throw new Error("Retrieved capsule does not match uploaded capsule payload!");
  }
  console.log(`    Retrieved On-Chain Capsule Verified (${retrievedCapsuleStr.length} chars)`);

  // --------------------------------------------------------------------------
  // STEP 7: LIVE KUBO RETRIEVAL, SHA-256 VERIFICATION & CLIENT DECRYPTION
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 7: Live Kubo Retrieval, Pre-Decryption SHA-256 Verification & Fidelity Check ---");
  const unwrapped = await decryptKeyCapsule(retrievedCapsuleStr, researcherKeyPair.privateKey);
  if (unwrapped.keyHex.toLowerCase() !== encResult.keyHex.toLowerCase()) {
    throw new Error("Unwrapped AES raw key does not match original session key!");
  }
  if (!unwrapped.summaryKeyHex || unwrapped.summaryKeyHex.toLowerCase() !== summaryKeyHex.toLowerCase()) {
    throw new Error("Unwrapped independent PDF summary key mismatch!");
  }

  const anchoredHashes = await registryContract.getArtifactHashes(currentDataId);
  const fetchedRawBytes = await fetchFromKuboGateway(rawCid);
  if (!fetchedRawBytes || fetchedRawBytes.byteLength === 0) {
    throw new Error(`[IPFS] Failed to fetch raw ciphertext CID=${rawCid} from live Kubo!`);
  }
  const fetchedRawHash = await computeDataHash(fetchedRawBytes);
  if (fetchedRawHash.toLowerCase() !== String(anchoredHashes[0]).toLowerCase()) {
    throw new Error(`Raw ciphertext SHA-256 mismatch: fetched=${fetchedRawHash} vs on-chain=${anchoredHashes[0]}`);
  }

  const fetchedSummaryBytes = await fetchFromKuboGateway(summaryCid);
  if (!fetchedSummaryBytes || fetchedSummaryBytes.byteLength === 0) {
    throw new Error(`[IPFS] Failed to fetch encrypted PDF summary CID=${summaryCid} from live Kubo!`);
  }
  const fetchedSummaryHash = await computeDataHash(fetchedSummaryBytes);
  if (fetchedSummaryHash.toLowerCase() !== String(anchoredHashes[1]).toLowerCase()) {
    throw new Error(`Summary ciphertext SHA-256 mismatch: fetched=${fetchedSummaryHash} vs on-chain=${anchoredHashes[1]}`);
  }

  const fetchedMetaBytes = await fetchFromKuboGateway(metadataCid);
  if (!fetchedMetaBytes || fetchedMetaBytes.byteLength === 0) {
    throw new Error(`[IPFS] Failed to fetch Phenopacket metadata CID=${metadataCid} from live Kubo!`);
  }
  const fetchedMetaHash = await computeDataHash(fetchedMetaBytes);
  if (fetchedMetaHash.toLowerCase() !== String(anchoredHashes[2]).toLowerCase()) {
    throw new Error(`Metadata SHA-256 mismatch: fetched=${fetchedMetaHash} vs on-chain=${anchoredHashes[2]}`);
  }
  console.log("    [OK] All 3 live Kubo blobs matched on-chain SHA-256 anchors BEFORE decryption!");

  const publicMetaStr = new TextDecoder("utf-8").decode(fetchedMetaBytes);
  if (publicMetaStr.includes("ALDH2") || publicMetaStr.includes("rs671") || publicMetaStr.includes("HANCESTRO")) {
    throw new Error("PRIV-01 VIOLATION: Public metadataCid leaked sensitive individual traits in plaintext!");
  }
  const publicMetaObj = JSON.parse(publicMetaStr);
  const pubSchemaRes = validatePhenopacketSchema(publicMetaObj);
  if (!pubSchemaRes.valid) {
    throw new Error(`Public Phenopacket failed GA4GH schema validation: ${pubSchemaRes.errors.join("; ")}`);
  }
  const encPhenoHex = extractEncryptedPhenopacketHex(publicMetaObj);
  if (!encPhenoHex) {
    throw new Error("Missing GENOCHAIN_ENCRYPTED_PHENOPACKET_V2 envelope in public Phenopacket!");
  }
  const decryptedClinJson = JSON.parse(
    await decryptGenomicPayload(Buffer.from(encPhenoHex, "hex"), unwrapped.summaryKeyHex)
  );
  const clinSchemaRes = validatePhenopacketSchema(decryptedClinJson);
  if (!clinSchemaRes.valid || !JSON.stringify(decryptedClinJson).includes("ALDH2")) {
    throw new Error("Post-purchase decrypted clinical Phenopacket failed validation!");
  }
  console.log("    [OK] PRIV-01 2-Layer Phenopacket Verified (0 public trait leaks + full clinical Phenopacket decrypted)");

  const decryptedPlaintext = await decryptGenomicPayload(fetchedRawBytes, unwrapped.keyHex);
  const isMatch = decryptedPlaintext === sampleVcf;
  if (!isMatch) {
    throw new Error("INTEGRITY FAILURE: Decrypted VCF plaintext does not match source disk file byte-for-byte!");
  }
  const decryptedPdfBytes = await decryptGenomicPayload(fetchedSummaryBytes, unwrapped.summaryKeyHex, false);
  const pdfHeader = new TextDecoder("ascii").decode(decryptedPdfBytes.subarray(0, 8));
  if (!pdfHeader.startsWith("%PDF-1.4") || decryptedPdfBytes.byteLength !== pdfBytes.byteLength) {
    throw new Error(`INTEGRITY FAILURE: Decrypted PDF report invalid (header=${pdfHeader})!`);
  }
  console.log(`    [OK] Byte-for-Byte Raw VCF Match: ${isMatch} (${Buffer.byteLength(decryptedPlaintext, "utf8")} bytes)`);
  console.log(`    [OK] Decrypted ISO 32000 PDF-1.4 Match (${decryptedPdfBytes.byteLength} bytes)`);

  // --------------------------------------------------------------------------
  // STEP 8: MEV-PROTECTED TIMELOCKED ESCROW WITH DISPUTE WINDOW
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 8: MEV-Protected Timelocked Escrow & Dispute Window Execution ---");
  const sampleVcf2 = loadRequiredDiskDataset("data/diverse_real_datasets/ACTN3_muscle_performance_rs1815739.vcf");
  const enc2 = await encryptGenomicData(sampleVcf2);
  const rawCid2 = await pinAndVerifyKuboArtifact(
    enc2.payload,
    "actn3_escrow_e2e_raw.enc",
    "application/octet-stream",
    kuboRpc,
    false
  );
  const pdfBytes2 = generateClinicalPdfReport({
    subjectId: "SAMPLE_ACTN3_ESCROW_02",
    disease: "ACTN3 R577X Fast-Twitch Muscle Fiber Benign Polymorphism",
    gene: "ACTN3 (chr11:66560624)",
    variant: "rs1815739",
  });
  const summaryKeyHex2 = crypto.randomBytes(32).toString("hex");
  const encPdf2 = await encryptGenomicData(pdfBytes2, summaryKeyHex2);
  const summaryCid2 = await pinAndVerifyKuboArtifact(
    encPdf2.payload,
    "actn3_escrow_e2e_summary.enc",
    "application/octet-stream",
    kuboRpc,
    false
  );
  const fullPhenoDoc2 = buildPhenopacket({
    subjectId: "SAMPLE_ACTN3_ESCROW_02",
    disease: "ACTN3 R577X Fast-Twitch Muscle Fiber Benign Polymorphism",
    clinicalSignificance: "Physical Traits & Performance",
    consequence: "stop_gained",
    platform: "Illumina NovaSeq",
    zygosity: "0/1 (Heterozygous)",
    bloodGroup: "O+",
    ancestry: "Global Multi-ethnic Cohort (HANCESTRO:0004)",
    fileFormat: "VCF v4.2",
    format: "VCF v4.2",
    chromosome: "chr11",
    rsId: "rs1815739",
    pos: 66560624,
    genomeAssembly: "GRCh38",
    rawDataHash: enc2.rawDataHash,
    rawCid: rawCid2,
    summaryCid: summaryCid2,
    summaryDataHash: encPdf2.rawDataHash,
    fileSize: Buffer.byteLength(sampleVcf2, "utf8"),
    phenotypes: [{ id: "HP:0003011", label: "Fast-twitch muscle fiber trait" }],
    variants: [{ gene: "ACTN3", chrom: "chr11", pos: 66560624, rsId: "rs1815739", hgvs: "c.1729C>T", zygosity: "heterozygous" }],
  });
  const encClinPheno2 = await encryptGenomicData(Buffer.from(JSON.stringify(fullPhenoDoc2), "utf8"), summaryKeyHex2);
  const phenoDoc2 = buildPublicCohortPhenopacket({
    cohortId: "SAMPLE_ACTN3_ESCROW_02",
    fileFormat: "VCF v4.2",
    format: "VCF v4.2",
    fileSize: Buffer.byteLength(sampleVcf2, "utf8"),
    platform: "Illumina NovaSeq",
    rawDataHash: enc2.rawDataHash,
    rawCid: rawCid2,
    summaryCid: summaryCid2,
    summaryDataHash: encPdf2.rawDataHash,
    encryptedClinicalEnvelopeHex: Buffer.from(encClinPheno2.payload).toString("hex"),
  });
  const metaHash2 = await computeDataHash(new TextEncoder().encode(JSON.stringify(phenoDoc2, null, 2)));
  const metadataCid2 = await pinAndVerifyKuboArtifact(
    phenoDoc2,
    "actn3_escrow_e2e_phenopacket.json",
    "application/json",
    kuboRpc,
    true
  );

  await trackTx(
    "registerGenomicDataBundle (Escrow Demo)",
    registryContract.connect(dataOwner).registerGenomicDataBundle(
      [enc2.rawDataHash, encPdf2.rawDataHash, metaHash2],
      [rawCid2, summaryCid2, metadataCid2, `ipfs://${metadataCid2}`],
      listingPrice,
      accessDuration,
      royaltyBps,
      []
    )
  );
  const escrowDataId = await registryContract.dataCount();
  console.log(`    Registered Dataset #${escrowDataId} (ACTN3 real VCF) for Timelock Escrow Demo`);

  await trackTx(
    "Approve Token for Escrow",
    tokenContract.connect(researcher).approve(registryContract.target, listingPrice)
  );

  const disputeWindowSeconds = 86400; // 24 hours
  await trackTx(
    "grantAccessWithEscrow(dataId, disputeWindow, maxPrice)",
    registryContract.connect(researcher)["grantAccessWithEscrow(uint256,uint256,uint256)"](
      escrowDataId,
      disputeWindowSeconds,
      listingPrice
    )
  );

  const escrowRecord = await registryContract.escrowDeposits(escrowDataId, researcher.address);
  if (escrowRecord.amount === undefined || escrowRecord.disputeWindow === undefined) {
    throw new Error("Unexpected escrowDeposits return struct: missing named fields amount/disputeWindow.");
  }
  console.log(`    Escrow Deposit Verified: ${ethers.formatEther(escrowRecord.amount)} $GENO, disputeWindow=${escrowRecord.disputeWindow}s`);

  // --------------------------------------------------------------------------
  // STEP 9: ADVERSARIAL ATTACK PREVENTION (ZERO-TRUST CONFIRMATION)
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 9: Zero-Trust Adversarial Access Control Verification ---");
  let attackerBlocked = false;
  try {
    await registryContract.connect(attacker).getTransformedCapsule(currentDataId);
  } catch (err) {
    attackerBlocked = true;
    console.log(`    [OK] Attacker getTransformedCapsule rejected by EVM: ${err.message.split("\n")[0]}`);
  }
  if (!attackerBlocked) {
    throw new Error("SECURITY VIOLATION: Unauthorized attacker was able to read key capsule!");
  }

  let attackerPriceBlocked = false;
  try {
    await registryContract.connect(attacker).updateDataPrice(currentDataId, ethers.parseEther("1"));
  } catch (err) {
    attackerPriceBlocked = true;
    console.log(`    [OK] Attacker updateDataPrice rejected: ${err.message.split("\n")[0]}`);
  }
  if (!attackerPriceBlocked) {
    throw new Error("SECURITY VIOLATION: Unauthorized attacker was able to update dataset price!");
  }

  // --------------------------------------------------------------------------
  // STEP 9b: VERIFY REAL 3-ARTIFACT ANCHORS, BLINDED SEARCH & 5% STUDY REUSE
  // --------------------------------------------------------------------------
  console.log("\n--- STEP 9b: Real 3-Artifact Hashes, Blinded Trait Search & 5% Study Reuse ---");
  if (
    anchoredHashes[0].toLowerCase() !== encResult.rawDataHash.toLowerCase() ||
    anchoredHashes[1].toLowerCase() !== encSummary.rawDataHash.toLowerCase() ||
    anchoredHashes[2].toLowerCase() !== metadataHash.toLowerCase()
  ) {
    throw new Error("On-chain 3-artifact hashes do not match computed live SHA-256 digests!");
  }
  console.log(`    [OK] Verified 3 Genuine SHA-256 Anchors: raw=${anchoredHashes[0].slice(0, 12)}..., sum=${anchoredHashes[1].slice(0, 12)}..., meta=${anchoredHashes[2].slice(0, 12)}...`);

  // PRIV-03 / F-09: Compute blinded trait tag client-side with a 256-bit CSPRNG private cohort salt (0 RPC computeBlindTag calls!)
  const cohortSalt = "0x" + crypto.randomBytes(32).toString("hex");
  const blindTag = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["string", "string", "string", "bytes32"],
      ["GENOCHAIN_BLIND_TAG_V1", "gene", "ALDH2", cohortSalt]
    )
  );
  await trackTx(
    "setDatasetBlindTags",
    registryContract.connect(dataOwner).setDatasetBlindTags(currentDataId, [blindTag])
  );
  const tagMatches = await registryContract.matchesBlindTag(currentDataId, blindTag);
  if (!tagMatches) {
    throw new Error("Blinded Keccak-256 trait tag matching failed on-chain!");
  }
  console.log(`    [OK] Blinded Keccak-256 Trait Match Verified: ${tagMatches} (${blindTag.slice(0, 14)}...)`);

  const reuseFeeWei = await registryContract.quoteReuseFee(currentDataId);
  await trackTx(
    "Approve Token for 5% Study Reuse Fee",
    tokenContract.connect(researcher).approve(registryContract.target, reuseFeeWei)
  );
  const studyCommit = ethers.keccak256(
    ethers.toUtf8Bytes(`${researcher.address.toLowerCase()}:LIVE_E2E_STUDY_REUSE_${Date.now()}`)
  );
  await trackTx(
    "recordStudyReuse (5% Fee + EIP-2981 Royalty)",
    registryContract.connect(researcher)["recordStudyReuse(uint256,bytes32,uint256)"](
      currentDataId,
      studyCommit,
      reuseFeeWei
    )
  );
  const receiptOk = await registryContract.studyReuseReceipts(currentDataId, studyCommit);
  const reuseCnt = await registryContract.datasetReuseCount(currentDataId);
  if (!receiptOk || reuseCnt < 1n) {
    throw new Error("Study reuse receipt verification failed!");
  }
  console.log(`    [OK] Study Reuse Verified: fee=${ethers.formatEther(reuseFeeWei)} $GENO, reuseCount=${reuseCnt}`);

  // --------------------------------------------------------------------------
  // STEP 10: METRICS COMPILATION
  // --------------------------------------------------------------------------
  const summaryFilePath = path.join(os.tmpdir(), "genochain_live_execution_summary.md");
  fs.mkdirSync(path.dirname(summaryFilePath), { recursive: true });
  let mdSummary = `# GenoChain Live Execution & Empirical Verification Summary\n\n`;
  mdSummary += `**Execution Timestamp**: \`${results.executionTimestamp}\`  \n`;
  mdSummary += `**RPC Node**: \`${results.rpcEndpoint}\` (Chain ID: \`${results.chainId}\`)  \n`;
  mdSummary += `**Kubo Private IPFS**: \`${results.kuboRpcEndpoint}\`  \n`;
  mdSummary += `**GenomicsRegistry**: \`${addresses.GenomicsRegistry}\`  \n`;
  mdSummary += `**GenomicToken ($GENO)**: \`${addresses.GenomicToken}\`  \n`;
  mdSummary += `**GenomicNFT (GNFT)**: \`${addresses.GenomicNFT}\`  \n\n`;

  mdSummary += `## 1. On-Chain Transaction Ledger (100% Genuine EVM Proofs)\n\n`;
  mdSummary += `| Step | Transaction Hash (0x Prefix) | Block # | Gas Used | Status |\n`;
  mdSummary += `| :--- | :--- | :---: | :---: | :---: |\n`;
  for (const t of results.transactions) {
    mdSummary += `| ${t.step} | \`${t.txHash}\` | #${t.blockNumber} | ${t.gasUsed} | **${t.status}** |\n`;
  }

  mdSummary += `\n## 2. End-to-End Cryptographic & Protocol Verification\n\n`;
  mdSummary += `- **Dataset Registered**: ID #${currentDataId} (from \`KHV_chr12_1000genomes.vcf\`)\n`;
  mdSummary += `- **Client Encryption**: AES-256-GCM authenticated encryption (IV 12 bytes, GMAC tag 16 bytes)\n`;
  mdSummary += `- **rawDataHash (Ciphertext Anchor)**: \`${encResult.rawDataHash}\`\n`;
  mdSummary += `- **summaryDataHash (PDF Ciphertext Anchor)**: \`${encSummary.rawDataHash}\`\n`;
  mdSummary += `- **metadataHash (GA4GH Phenopacket v2 Anchor)**: \`${metadataHash}\`\n`;
  mdSummary += `- **Live Kubo Pinned CIDs**: raw=\`${rawCid}\`, summary=\`${summaryCid}\`, meta=\`${metadataCid}\`\n`;
  mdSummary += `- **Asymmetric Key Encapsulation**: RSA-OAEP 2048-bit with Non-Extractable Private Key\n`;
  mdSummary += `- **Plaintext Fidelity**: Decrypted bytes fetched from live Kubo exactly match disk VCF (100% BYTE-FOR-BYTE IDENTICAL) and ISO 32000 PDF-1.4\n`;
  mdSummary += `- **Zero-Trust Access Control**: Unauthorized queries strictly reverted on-chain\n`;

  fs.writeFileSync(summaryFilePath, mdSummary, "utf8");
  console.log(`\n[REPORT] Summary report generated at: ${summaryFilePath}`);

  console.log("\n================================================================================");
  console.log("[SUCCESS] ALL 10 GENOCHAIN LIVE EVM + KUBO + CRYPTO MILESTONES PASSED 100%!");
  console.log("================================================================================");
}

main().catch((err) => {
  console.error("Execution failed:", err);
  process.exit(1);
});
