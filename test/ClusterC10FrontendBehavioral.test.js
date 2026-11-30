import { expect } from "chai";
import fs from "fs";
import path from "path";
import {
  computeCatalogFloorPrice,
  formatCatalogFloorPrice,
  resolveDatasetAttribution
} from "../frontend/src/utils/catalogMetrics.js";
import { resolveTimelockProposalTarget } from "../frontend/src/utils/timelockProposalHelper.js";
import {
  loadBlindTagsFromMemory,
  recordMintedBlindTagsInMemory,
  clearBlindTagsMemoryStore
} from "../frontend/src/utils/blindTagMemoryStore.js";
import {
  isExactTargetChain,
  ensureWalletOnConfiguredChain,
  measureCiphertextWireTelemetry,
  executeGuardedSessionAbort
} from "../frontend/src/utils/web3ChainHelpers.js";
import { computeWalletDatasetRoyalty } from "../frontend/src/utils/royaltyAccounting.js";
import { PRESET_CATALOG } from "../frontend/src/services/vcf/presetCatalog.js";
import { KHV_1000G_MULTI_LOCUS_VCF } from "../frontend/src/services/vcf/presetSyntheticSamples.js";
import { parseVcfMetadata } from "../frontend/src/services/vcf/vcfParser.js";
import { encryptGenomicData, encryptGenomicDataChunked } from "../crypto/client_crypto.js";
import { buildSiweGatewayHeaders } from "../ipfs/kubo_client.js";

describe("Cluster C10 — Frontend Behavioral Unit Suite (FE-01..06, ADD-03a..e, TEST-05)", function () {
  this.timeout(60_000);

  it("ADD-03c: computeCatalogFloorPrice returns min Active listing price (featured=100 vs Active=50 -> 50) and N/A when 0 Active", function () {
    const catalog = [
      { dataId: 1, price: 100, status: "Active" }, // featured hero item
      { dataId: 2, price: 10, status: "Paused" },  // paused item must NOT lower floor
      { dataId: 3, price: 5, status: "Revoked" },  // revoked item must NOT lower floor
      { dataId: 4, price: 50, status: "Active" },  // cheaper Active item -> true floor!
    ];
    const floor = computeCatalogFloorPrice(catalog);
    expect(floor).to.equal(50);
    expect(formatCatalogFloorPrice(floor)).to.equal("50 $GENO");

    // When no Active listings exist, floor price must be null -> "N/A"
    const noActive = [
      { dataId: 1, price: 40, status: "Paused" },
      { dataId: 2, price: 25, status: "Revoked" },
    ];
    expect(computeCatalogFloorPrice(noActive)).to.equal(null);
    expect(formatCatalogFloorPrice(computeCatalogFloorPrice(noActive))).to.equal("N/A");
  });

  it("ADD-03e: resolveDatasetAttribution never fabricates consortium/lab names from gene symbols and seedMetadata separates platform from ancestry", function () {
    const missingLabDataset = {
      dataId: 99,
      geneSymbol: "ACTN3",
      gene: "ACTN3 (rs1815739)",
      currentOwner: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    };
    const attrEn = resolveDatasetAttribution(missingLabDataset, "en");
    const attrVi = resolveDatasetAttribution(missingLabDataset, "vi");
    expect(attrEn).to.not.include("Sports Genomics");
    expect(attrVi).to.not.include("Sports Genomics");
    expect(attrEn).to.include("0x7099...79C8");
    expect(attrVi).to.include("0x7099...79C8");

    const missingOwnerAndLab = { dataId: 100, geneSymbol: "HERC2" };
    expect(resolveDatasetAttribution(missingOwnerAndLab, "en")).to.equal(
      "Independent Data Provider (Unspecified Lab)"
    );

    const explicitLabDataset = {
      dataId: 101,
      geneSymbol: "HERC2",
      labName: "HCMC Molecular Reference Lab",
    };
    expect(resolveDatasetAttribution(explicitLabDataset, "en")).to.equal("HCMC Molecular Reference Lab");

    const seedMeta = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/seedMetadata.json"), "utf8"));
    const seed11 = seedMeta.seeds.find((s) => Number(s.dataId) === 11);
    expect(seed11.platform).to.equal("Illumina NovaSeq");
    // PRIV-01 / F-01: Public seedMetadata.json carries 0 sensitive individual attributes (including ancestry)
    expect(seed11).to.not.have.property("ancestry");
  });

  it("FE-01, ADD-03b, ADD-03d & GW-03: 0/40 raw seed files in frontend/public/, 13 presets use in-memory sampleContent (rejecting SPA HTML fallbacks), BAM/GNC2 labels align, and SIWE strips trailing /ipfs", async function () {
    expect(fs.existsSync(path.resolve("frontend/public/downloaded"))).to.equal(false);
    expect(fs.existsSync(path.resolve("frontend/public/datasets"))).to.equal(false);
    expect(fs.existsSync(path.resolve("frontend/public/samples"))).to.equal(false);

    const dlPy = fs.readFileSync(path.resolve("scripts/datasets/download_real_sample.py"), "utf8");
    expect(dlPy).to.not.include("frontend");
    expect(dlPy).to.include("downloaded_real_samples");

    const deployJs = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
    expect(deployJs).to.not.include("frontend/public/samples");
    expect(deployJs).to.include("data/seed_samples/");

    const studioJsx = fs.readFileSync(path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"), "utf8");
    expect(studioJsx).to.include("if (!preset.sampleContent && preset.url)");
    expect(studioJsx).to.include('respContentType.includes("text/html")');

    const presetEntries = Object.values(PRESET_CATALOG);
    expect(presetEntries.length).to.equal(13);
    for (const p of presetEntries) {
      expect(p.url, `Preset ${p.id} must not point to public /datasets or /samples`).to.equal(undefined);
      expect(p.sampleContent, `Missing sampleContent on ${p.id}`).to.be.a("string").and.not.empty;
      const parsed = parseVcfMetadata(p.sampleContent, p.file, "en");
      expect(parsed.detectedFormat).to.be.a("string").and.not.equal("UNSPECIFIED");
    }

    // GW-03 reverse-proxy /gateway/ipfs & /v1/ipfs URI normalization check
    let capturedSiweMsg = "";
    const mockSigner = {
      getAddress: async () => "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      signMessage: async (m) => {
        capturedSiweMsg = m;
        return "0x" + "11".repeat(64) + "1b";
      },
    };
    const cidSample = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
    const hdrs = await buildSiweGatewayHeaders({
      signer: mockSigner,
      cid: cidSample,
      dataId: 1,
      chainId: 84532,
      registryAddress: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
      action: "fetch",
      gatewayUrl: "https://gateway.genochain.org/gateway/v1/ipfs/",
    });
    expect(hdrs["X-GenoChain-Domain"]).to.equal("gateway.genochain.org");
    expect(hdrs["X-GenoChain-Uri"]).to.equal(`https://gateway.genochain.org/gateway/ipfs/${cidSample}`);
    expect(capturedSiweMsg).to.include(`URI: https://gateway.genochain.org/gateway/ipfs/${cidSample}`);

    // Default KHV_1000G multi-locus content matches KHV_chr12_1000genomes.vcf (3 variants: ALDH2 + ADH1B)
    const diskKhv = fs.readFileSync(path.resolve("data/diverse_real_datasets/KHV_chr12_1000genomes.vcf"), "utf8").trim();
    expect(KHV_1000G_MULTI_LOCUS_VCF.trim()).to.equal(diskKhv);

    // BAM format label consistency across EN/VI
    const bamEn = parseVcfMetadata("", "alignment.bam", "en");
    const bamVi = parseVcfMetadata("", "alignment.bam", "vi");
    expect(bamEn.detectedFormat).to.equal("BAM (Binary)");
    expect(bamVi.detectedFormat).to.equal("BAM (Binary)");
  });

  it("FE-02: measureCiphertextWireTelemetry captures real upload-session IV/tag/wire-bytes and detects leaked plaintext probes", async function () {
    const sampleVcf = KHV_1000G_MULTI_LOCUS_VCF;
    const previewEnc = await encryptGenomicData(sampleVcf, null, { includeKeyHex: false });
    const uploadEnc = await encryptGenomicData(sampleVcf, null, { includeKeyHex: false });

    const previewTag = Buffer.from(previewEnc.ciphertext.subarray(previewEnc.ciphertext.length - 16)).toString("hex");
    const uploadTag = Buffer.from(uploadEnc.ciphertext.subarray(uploadEnc.ciphertext.length - 16)).toString("hex");

    const previewTel = measureCiphertextWireTelemetry({
      plaintextBytes: sampleVcf,
      encryptedBytes: previewEnc.payload,
      ivHex: previewEnc.ivHex,
      tagHex: previewTag,
      dataHash: previewEnc.rawDataHash,
      encryptionFormat: "AES-256-GCM",
      sessionStage: "PREVIEW_RAM",
    });
    const uploadTel = measureCiphertextWireTelemetry({
      plaintextBytes: sampleVcf,
      encryptedBytes: uploadEnc.payload,
      ivHex: uploadEnc.ivHex,
      tagHex: uploadTag,
      dataHash: uploadEnc.rawDataHash,
      encryptionFormat: "AES-256-GCM",
      sessionStage: "UPLOAD_SESSION_VERIFIED",
    });

    expect(uploadTel.ivHex).to.not.equal(previewTel.ivHex);
    expect(uploadTel.tagHex).to.not.equal(previewTel.tagHex);
    expect(uploadTel.plaintextBytesOverWire).to.equal(0);
    expect(uploadTel.ciphertextSize).to.equal(uploadEnc.payload.byteLength);
    expect(uploadTel.sessionStage).to.equal("UPLOAD_SESSION_VERIFIED");
    expect(previewTel.executedWindowProbes).to.be.greaterThan(0);
    expect(previewTel.executedMarkerProbes).to.be.greaterThan(0);
    expect(previewTel.executedProbeCount).to.equal(previewTel.executedWindowProbes + previewTel.executedMarkerProbes);
    expect(uploadTel.executedWindowProbes).to.be.greaterThan(0);
    expect(uploadTel.executedMarkerProbes).to.be.greaterThan(0);
    expect(uploadTel.executedProbeCount).to.equal(uploadTel.executedWindowProbes + uploadTel.executedMarkerProbes);

    // Zero-probe check: empty/unencrypted short wire payload MUST report executedProbeCount === 0 (never verified clean)
    const uninspectedTel = measureCiphertextWireTelemetry({
      plaintextBytes: sampleVcf,
      encryptedBytes: null,
      encryptionFormat: "AES-256-GCM",
      sessionStage: "PREVIEW_RAM",
    });
    expect(uninspectedTel.executedWindowProbes).to.equal(0);
    expect(uninspectedTel.executedMarkerProbes).to.equal(0);
    expect(uninspectedTel.executedProbeCount).to.equal(0);
    expect(uninspectedTel.plaintextBytesOverWire).to.equal(0);
    expect(uninspectedTel.status).to.include("Not Yet Inspected");
    expect(uninspectedTel.status).to.not.include("0 leaked plaintext bytes");

    // Negative check: if raw plaintext bytes leak into the wire buffer, plaintextBytesOverWire MUST be > 0!
    const leakyWire = new TextEncoder().encode(sampleVcf);
    const leakyTel = measureCiphertextWireTelemetry({
      plaintextBytes: sampleVcf,
      encryptedBytes: leakyWire,
      encryptionFormat: "BROKEN",
    });
    expect(leakyTel.plaintextBytesOverWire).to.be.greaterThan(0);
    expect(leakyTel.executedWindowProbes).to.be.greaterThan(0);
    expect(leakyTel.executedMarkerProbes).to.equal(0);
    expect(leakyTel.executedProbeCount).to.equal(leakyTel.executedWindowProbes);

    // Chunked GNC2 session check
    const gnc2Enc = await encryptGenomicDataChunked(sampleVcf, { includeKeyHex: false });
    const gnc2Tel = measureCiphertextWireTelemetry({
      plaintextBytes: sampleVcf,
      encryptedBytes: gnc2Enc.payload,
      ivHex: Buffer.from(gnc2Enc.payload.subarray(24, 36)).toString("hex"),
      dataHash: gnc2Enc.rawDataHash,
      encryptionFormat: "GNC2 (64KB AES-256-GCM)",
      sessionStage: "UPLOAD_SESSION_VERIFIED",
    });
    expect(gnc2Tel.plaintextBytesOverWire).to.equal(0);
    expect(gnc2Tel.encryptionFormat).to.include("GNC2");
    expect(gnc2Tel.executedWindowProbes).to.be.greaterThan(0);
    expect(gnc2Tel.executedMarkerProbes).to.be.greaterThan(0);
    expect(gnc2Tel.executedProbeCount).to.equal(gnc2Tel.executedWindowProbes + gnc2Tel.executedMarkerProbes);
  });

  it("FE-03: enforces exact 31337 chainId (rejects 1337), re-verifies eth_chainId after wallet_addEthereumChain, selects per-contract Timelock delay, and keeps blind tags out of sessionStorage", async function () {
    // 1. Exact chain ID check: 1337 (0x539) MUST be rejected when configuredChainId === 31337
    expect(isExactTargetChain("0x7a69", 31337, true)).to.equal(true);
    expect(isExactTargetChain(31337, 31337, true)).to.equal(true);
    expect(isExactTargetChain("0x539", 31337, true)).to.equal(false);
    expect(isExactTargetChain(1337, 31337, true)).to.equal(false);

    // 2. Post-wallet_addEthereumChain eth_chainId re-verification:
    //    Case A: wallet adds chain on 4902 but user stays on 0x1 -> MUST return ok: false!
    let currentHexA = "0x1";
    const mockProviderStuck = {
      async request({ method }) {
        if (method === "eth_chainId") return currentHexA;
        if (method === "wallet_switchEthereumChain") {
          const e = new Error("Unrecognized chain");
          e.code = 4902;
          throw e;
        }
        if (method === "wallet_addEthereumChain") {
          // Wallet added network config but did NOT switch active chain
          return null;
        }
        return null;
      },
    };
    const resStuck = await ensureWalletOnConfiguredChain(mockProviderStuck, {
      configuredChainId: 31337,
      configuredChainHex: "0x7a69",
      configuredChainName: "Hardhat Localhost (31337)",
      configuredRpcUrl: "http://127.0.0.1:8545",
    });
    expect(resStuck.ok).to.equal(false);

    //    Case B: wallet adds chain on 4902 AND switches active chain to 0x7a69 -> returns ok: true!
    let currentHexB = "0x1";
    const mockProviderSwitched = {
      async request({ method }) {
        if (method === "eth_chainId") return currentHexB;
        if (method === "wallet_switchEthereumChain") {
          const e = new Error("Unrecognized chain");
          e.code = 4902;
          throw e;
        }
        if (method === "wallet_addEthereumChain") {
          currentHexB = "0x7a69";
          return null;
        }
        return null;
      },
    };
    const resSwitched = await ensureWalletOnConfiguredChain(mockProviderSwitched, {
      configuredChainId: 31337,
      configuredChainHex: "0x7a69",
      configuredChainName: "Hardhat Localhost (31337)",
      configuredRpcUrl: "http://127.0.0.1:8545",
    });
    expect(resSwitched.ok).to.equal(true);

    // 3. Two distinct Timelocks with different getMinDelay() values (86,400s vs 172,800s)
    const tlRegistry = "0x1111111111111111111111111111111111111111";
    const tlToken = "0x2222222222222222222222222222222222222222";
    const telemetry = {
      isRegistryTimelock: true,
      registryOwner: tlRegistry,
      isTokenTimelock: true,
      tokenOwner: tlToken,
      timelockAddress: tlRegistry,
      timelockMinDelay: 86_400,
      timelockDelaysByAddress: {
        [tlRegistry.toLowerCase()]: 86_400,
        [tlToken.toLowerCase()]: 172_800,
      },
    };
    const regTarget = resolveTimelockProposalTarget({ targetKey: "registry", telemetry });
    const tokTarget = resolveTimelockProposalTarget({ targetKey: "token", telemetry });
    expect(regTarget.timelockAddr).to.equal(tlRegistry);
    expect(regTarget.delayBig).to.equal(86_400n);
    expect(tokTarget.timelockAddr).to.equal(tlToken);
    expect(tokTarget.delayBig).to.equal(172_800n);

    // 4. Blind tag memory store writes ZERO entries to window.sessionStorage and purges legacy keys
    const fakeStore = new Map([["genochain_blind_tags_session_v1_0xabc", '{"1":{"entries":[{"key":"gene","value":"ALDH2"}]}}']]);
    const prevWin = globalThis.window;
    globalThis.window = {
      sessionStorage: {
        get length() {
          return fakeStore.size;
        },
        key(idx) {
          return Array.from(fakeStore.keys())[idx] ?? null;
        },
        getItem(k) {
          return fakeStore.get(k) ?? null;
        },
        setItem(k, v) {
          fakeStore.set(k, v);
        },
        removeItem(k) {
          fakeStore.delete(k);
        },
      },
    };
    try {
      recordMintedBlindTagsInMemory("0xAbC", 7, {
        entries: [{ key: "gene", value: "ACTN3" }],
        salt: "PRIVATE_COHORT_123",
        customSaltUsed: true,
      });
      expect(fakeStore.size).to.equal(0);
      const mem = loadBlindTagsFromMemory("0xabc");
      expect(mem["7"].entries).to.deep.equal([{ key: "gene", value: "ACTN3" }]);
      clearBlindTagsMemoryStore();
      expect(loadBlindTagsFromMemory("0xabc")).to.deep.equal({});
    } finally {
      globalThis.window = prevWin;
    }
  });

  it("FE-04: CSP fails closed to connect-src 'self' on non-local without allowlist and eliminates wildcard https:/ports on local", async function () {
    const rawHtml = fs.readFileSync(path.resolve("frontend/index.html"), "utf8");
    expect(rawHtml).to.include("default-src 'self';");
    expect(rawHtml).to.not.include("127.0.0.1:*");
    expect(rawHtml).to.not.include("localhost:*");
    const localConnectMatch = rawHtml.match(/connect-src\s+([^;]+);/i);
    expect(localConnectMatch).to.not.equal(null);
    expect(localConnectMatch[1].split(/\s+/)).to.not.include("https:");

    const prevChain = process.env.VITE_CHAIN_ID;
    const prevAllow = process.env.VITE_CSP_CONNECT_ALLOWLIST;
    try {
      process.env.VITE_CHAIN_ID = "11155111";
      delete process.env.VITE_CSP_CONNECT_ALLOWLIST;
      const { default: viteConfigFactory } = await import("../frontend/vite.config.js");
      const cfgNoAllow = viteConfigFactory({ mode: "production" });
      const pluginNoAllow = cfgNoAllow.plugins.find((p) => p && p.name === "genochain-prod-csp-hardening");
      const outNoAllow = pluginNoAllow.transformIndexHtml(rawHtml);
      expect(outNoAllow).to.include("connect-src 'self';");
      expect(outNoAllow).to.not.include("127.0.0.1");
      expect(outNoAllow).to.not.include("localhost");
    } finally {
      if (prevChain === undefined) delete process.env.VITE_CHAIN_ID;
      else process.env.VITE_CHAIN_ID = prevChain;
      if (prevAllow === undefined) delete process.env.VITE_CSP_CONNECT_ALLOWLIST;
      else process.env.VITE_CSP_CONNECT_ALLOWLIST = prevAllow;
    }
  });

  it("CP-2 / F5-30: guards BOTH forward and reverse Web3 epoch races before incrementing epoch or wiping session/RAM keys", async function () {
    // 1. FORWARD RACE: Session #1 resolves LATE after Session #2 aborted on wrong chain -> RAM & context stay wiped
    const epochRef = { current: 0 };
    const ctxState = {
      account: "",
      signer: null,
      contractsSigner: null,
      researcherKeyPair: null,
      isPubKeyRegisteredOnChain: false,
      wrongChain: false,
    };

    // Start Session #1
    const epoch1 = ++epochRef.current; // 1
    // Session #2 starts before Session #1 completes, hits wrong chain and aborts
    const epoch2 = ++epochRef.current; // 2
    ctxState.account = "0x1111111111111111111111111111111111111111";
    ctxState.signer = { addr: "stale" };
    ctxState.contractsSigner = { addr: "stale" };
    ctxState.researcherKeyPair = { privateKey: "ram-key-1" };
    ctxState.isPubKeyRegisteredOnChain = true;

    const abortedForward = executeGuardedSessionAbort(epochRef, epoch2, () => {
      ctxState.account = "";
      ctxState.signer = null;
      ctxState.contractsSigner = null;
      ctxState.researcherKeyPair = null;
      ctxState.isPubKeyRegisteredOnChain = false;
      ctxState.wrongChain = true;
    });
    expect(abortedForward).to.equal(true);
    expect(epochRef.current).to.equal(3);
    // Late Session #1 completion checks epochRef.current === epoch1 -> skipped!
    if (epochRef.current === epoch1) {
      ctxState.account = "0x1111111111111111111111111111111111111111";
      ctxState.researcherKeyPair = { privateKey: "leaked-stale-key" };
    }
    expect(ctxState.account).to.equal("");
    expect(ctxState.signer).to.equal(null);
    expect(ctxState.contractsSigner).to.equal(null);
    expect(ctxState.researcherKeyPair).to.equal(null);
    expect(ctxState.isPubKeyRegisteredOnChain).to.equal(false);
    expect(ctxState.wrongChain).to.equal(true);

    // 2. REVERSE RACE: Session #1 error arrives LATE after Wallet #2 already connected cleanly -> MUST be ignored without incrementing epoch or wiping Wallet #2!
    const epochWallet2 = ++epochRef.current; // 4
    ctxState.account = "0x2222222222222222222222222222222222222222";
    ctxState.signer = { addr: "wallet2" };
    ctxState.contractsSigner = { addr: "wallet2" };
    ctxState.researcherKeyPair = { privateKey: "wallet2-ram-key" };
    ctxState.isPubKeyRegisteredOnChain = true;
    ctxState.wrongChain = false;

    let staleCleanupCalled = false;
    const abortedReverse = executeGuardedSessionAbort(epochRef, epoch1, () => {
      staleCleanupCalled = true;
      ctxState.account = "";
      ctxState.researcherKeyPair = null;
    });
    expect(abortedReverse).to.equal(false);
    expect(staleCleanupCalled).to.equal(false);
    expect(epochRef.current).to.equal(epochWallet2);
    expect(ctxState.account).to.equal("0x2222222222222222222222222222222222222222");
    expect(ctxState.signer).to.deep.equal({ addr: "wallet2" });
    expect(ctxState.researcherKeyPair).to.deep.equal({ privateKey: "wallet2-ram-key" });
    expect(ctxState.isPubKeyRegisteredOnChain).to.equal(true);

    // Source verification that Web3Context wires executeGuardedSessionAbort across connectWallet, accountsChanged & chainChanged
    const web3CtxSrc = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3CtxSrc).to.include("executeGuardedSessionAbort");
    expect(web3CtxSrc).to.include("abortAndClearSessionKeys(myEpoch");
    const chainBlock = web3CtxSrc.slice(web3CtxSrc.indexOf("const handleChainChanged"));
    expect(chainBlock).to.include("abortAndClearSessionKeys(myEpoch");
  });

  it("CP-2 / ADD-01 & FE-02: propagates RoyaltyPaid RPC error state (null instead of 0.0) and enforces 3-stage sliding-window + VCF-header wire audit with zero hardcoded 0-byte string", async function () {
    // 1. ADD-01: computeWalletDatasetRoyalty returns error + null (NOT 0) when RoyaltyPaid RPC sync fails
    const errRoyalty = computeWalletDatasetRoyalty(
      {
        dataId: 1,
        originalCreator: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        currentOwner: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        royaltySyncStatus: "error",
        accumulatedRoyalty: null,
        royaltyWeiByReceiver: null,
      },
      "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    );
    expect(errRoyalty.royaltySyncStatus).to.equal("error");
    expect(errRoyalty.walletEarnedGeno).to.equal(null);
    expect(errRoyalty.datasetTotalRoyaltyGeno).to.equal(null);

    const catalogSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useGenomicCatalog.js"), "utf8");
    const donorPortalSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/DonorPortal.jsx"), "utf8");
    const vaultSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"), "utf8");
    expect(catalogSrc).to.include('royaltySyncStatus = "error"');
    expect(donorPortalSrc).to.include('id="donor-royalty-sync-error-banner"');
    expect(vaultSrc).to.include('t("royaltySyncErrorLabel")');

    // 2. FE-02: 3 distinct stages PREVIEW_RAM -> PAYLOAD_PREPARED -> WIRE_TRANSMITTED + interior sliding-window & VCF header leak detection
    const largeVcf =
      "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\n" +
      Array.from({ length: 400 }, (_, i) => `chr12\t${111800000 + i}\trs${600 + i}\tG\tA\t99\tPASS\tDP=50;AF=0.25`).join("\n") +
      "\n";
    const enc = await encryptGenomicData(largeVcf, null, { includeKeyHex: false });
    const tagHex = Buffer.from(enc.ciphertext.subarray(enc.ciphertext.length - 16)).toString("hex");

    const telPreview = measureCiphertextWireTelemetry({
      plaintextBytes: largeVcf,
      encryptedBytes: enc.payload,
      ivHex: enc.ivHex,
      tagHex,
      dataHash: enc.rawDataHash,
      sessionStage: "PREVIEW_RAM",
    });
    const telPrepared = measureCiphertextWireTelemetry({
      plaintextBytes: largeVcf,
      encryptedBytes: enc.payload,
      ivHex: enc.ivHex,
      tagHex,
      dataHash: enc.rawDataHash,
      sessionStage: "PAYLOAD_PREPARED",
    });
    const telRawUploaded = measureCiphertextWireTelemetry({
      plaintextBytes: largeVcf,
      encryptedBytes: enc.payload,
      ivHex: enc.ivHex,
      tagHex,
      dataHash: enc.rawDataHash,
      rawCid: "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx",
      uploadedArtifactCount: 1,
      totalArtifactCount: 3,
      sessionStage: "RAW_UPLOADED",
    });
    const telSummaryUploaded = measureCiphertextWireTelemetry({
      plaintextBytes: largeVcf,
      encryptedBytes: enc.payload,
      ivHex: enc.ivHex,
      tagHex,
      dataHash: enc.rawDataHash,
      rawCid: "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx",
      summaryCid: "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ",
      uploadedArtifactCount: 2,
      totalArtifactCount: 3,
      sessionStage: "SUMMARY_UPLOADED",
    });
    const telTransmitted = measureCiphertextWireTelemetry({
      plaintextBytes: largeVcf,
      encryptedBytes: enc.payload,
      ivHex: enc.ivHex,
      tagHex,
      dataHash: enc.rawDataHash,
      rawCid: "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx",
      summaryCid: "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ",
      metadataCid: "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
      uploadedArtifactCount: 3,
      totalArtifactCount: 3,
      sessionStage: "WIRE_TRANSMITTED",
    });

    expect(telPreview.sessionStage).to.equal("PREVIEW_RAM");
    expect(telPreview.uploadedArtifactCount).to.equal(0);
    expect(telPreview.plaintextBytesOverWire).to.equal(0);
    expect(telPrepared.sessionStage).to.equal("PAYLOAD_PREPARED");
    expect(telPrepared.uploadedArtifactCount).to.equal(0);
    expect(telPrepared.plaintextBytesOverWire).to.equal(0);
    expect(telRawUploaded.sessionStage).to.equal("RAW_UPLOADED");
    expect(telRawUploaded.uploadedArtifactCount).to.equal(1);
    expect(telRawUploaded.status).to.include("1/3");
    expect(telSummaryUploaded.sessionStage).to.equal("SUMMARY_UPLOADED");
    expect(telSummaryUploaded.uploadedArtifactCount).to.equal(2);
    expect(telSummaryUploaded.status).to.include("2/3");
    expect(telTransmitted.sessionStage).to.equal("WIRE_TRANSMITTED");
    expect(telTransmitted.uploadedArtifactCount).to.equal(3);
    expect(telTransmitted.status).to.include("3/3");
    expect(telTransmitted.status).to.include("raw sample probes matched");
    expect(telTransmitted.status).to.not.include("0 leaked plaintext bytes");
    expect(telTransmitted.plaintextBytesOverWire).to.equal(0);

    // Interior sliding-window leak: inject a plaintext slice from the MIDDLE of largeVcf into the MIDDLE of ciphertext
    const mutatedMid = new Uint8Array(enc.payload);
    const plainBytes = new TextEncoder().encode(largeVcf);
    const midSlice = plainBytes.subarray(Math.floor(plainBytes.length / 2), Math.floor(plainBytes.length / 2) + 128);
    mutatedMid.set(midSlice, Math.floor(mutatedMid.length / 2));
    const telMidLeak = measureCiphertextWireTelemetry({
      plaintextBytes: largeVcf,
      encryptedBytes: mutatedMid,
      ivHex: enc.ivHex,
      tagHex,
      dataHash: enc.rawDataHash,
      sessionStage: "WIRE_TRANSMITTED",
    });
    expect(telMidLeak.plaintextBytesOverWire).to.be.greaterThan(0);

    // VCF header marker leak even when plaintext differs: inject "##fileformat=VCF" into ciphertext
    const mutatedHdr = new Uint8Array(enc.payload);
    mutatedHdr.set(new TextEncoder().encode("##fileformat=VCFv4.2"), 64);
    const telHdrLeak = measureCiphertextWireTelemetry({
      plaintextBytes: "completely different content without vcf header",
      encryptedBytes: mutatedHdr,
      ivHex: enc.ivHex,
      tagHex,
      dataHash: enc.rawDataHash,
      sessionStage: "WIRE_TRANSMITTED",
    });
    expect(telHdrLeak.plaintextBytesOverWire).to.be.greaterThan(0);
    expect(telHdrLeak.executedMarkerProbes).to.be.greaterThan(0);
    expect(telHdrLeak.executedProbeCount).to.equal(telHdrLeak.executedWindowProbes + telHdrLeak.executedMarkerProbes);

    // Verify LiveTransmissionAudit.jsx, PipelineProgressMonitor.jsx, and DragDropMintingStudio.jsx enforce executedProbeCount === 0 ("Not Yet Inspected" / "Chưa kiểm tra") and separate raw payload probes from 1/3..3/3 publishStep
    const auditUiSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/LiveTransmissionAudit.jsx"), "utf8");
    const monitorUiSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/PipelineProgressMonitor.jsx"), "utf8");
    const studioUiSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"), "utf8");
    const dsServiceSrc = fs.readFileSync(path.resolve("frontend/src/services/datasetService.js"), "utf8");
    expect(auditUiSrc).to.include("WIRE_TRANSMITTED");
    expect(auditUiSrc).to.include("RAW_UPLOADED");
    expect(auditUiSrc).to.include("SUMMARY_UPLOADED");
    expect(auditUiSrc).to.include("PAYLOAD_PREPARED");
    expect(auditUiSrc).to.include("PREVIEW_RAM");
    expect(auditUiSrc).to.include("auditLeakDetectedVal");
    expect(auditUiSrc).to.include("executedProbeCount");
    expect(auditUiSrc).to.include("txAuditNotYetInspected");
    expect(auditUiSrc).to.include('id="ipfs-bundle-upload-progress"');
    expect(auditUiSrc).to.include('data-telemetry-scope="raw-payload-probe"');
    expect(dsServiceSrc).to.include('sessionStage: "RAW_UPLOADED"');
    expect(dsServiceSrc).to.include('sessionStage: "SUMMARY_UPLOADED"');
    expect(dsServiceSrc).to.include('sessionStage: "WIRE_TRANSMITTED"');
    expect(auditUiSrc).to.not.match(/<div className="summary-val zero-leakage">\s*\{t\("statZeroLeakage"\)\}\s*<\/div>/);
    expect(monitorUiSrc).to.include("executedProbeCount");
    expect(monitorUiSrc).to.include("txAuditNotYetInspected");
    expect(monitorUiSrc).to.include('data-progress-scope="publish-step-pipeline"');
    expect(monitorUiSrc).to.include("{normalizedPublishStep}/3");
    expect(studioUiSrc).to.include("executedProbeCount: 0");
    expect(studioUiSrc).to.include("txAuditNotYetInspected");
  });
});
