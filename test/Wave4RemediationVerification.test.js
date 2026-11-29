import { expect } from "chai";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import hre from "hardhat";

import { sanitizeGenomicMetadata } from "../frontend/src/utils/asyncResilience.js";
import {
  EXPECTED_ZKEY_SHA256,
  verifyZkeyIntegrity,
} from "../crypto/zk/groth16_prover.js";
import {
  TIMELOCK_ACTIONS,
  encodeTimelockAdminAction,
} from "../frontend/src/features/admin/timelockEncoder.js";
import {
  waitForCommitRevealNextBlock,
  fetchPhenopacketMetadata,
} from "../frontend/src/services/datasetService.js";
import { clearLocalIpfsCache } from "../ipfs/pinata_uploader.js";
import { en } from "../frontend/src/i18n/locales/en.js";
import { vi } from "../frontend/src/i18n/locales/vi.js";

describe("Wave 4 Remediation Verification (F69, F70, F72-F77, F79-F82, F84-F87)", function () {
  this.timeout(90000);
  let ethers;

  before(async function () {
    ({ ethers } = await hre.network.create());
  });

  // =========================================================================
  // F72: Vite /ipfs-rpc proxy strips browser Origin & Referer headers for Kubo 0.32.1
  // =========================================================================
  it("F72: frontend/vite.config.js /ipfs-rpc proxy strips Origin and Referer headers so fresh Kubo 0.32.1 returns 200 OK", async function () {
    const viteSrc = fs.readFileSync(path.resolve("frontend/vite.config.js"), "utf8");
    expect(viteSrc).to.include('proxyReq.removeHeader("origin")');
    expect(viteSrc).to.include('proxyReq.removeHeader("referer")');
    expect(viteSrc).to.include('proxyReq.setHeader("user-agent", "GenoChain-Vite-Proxy/1.0")');
    expect(viteSrc).to.include("configure: stripBrowserOriginHeaders");

    // Live empirical test against an in-process Kubo 0.32.1-strict server rejecting Origin, Referer, OR Mozilla User-Agent
    let observedOrigin = "UNSET";
    let observedReferer = "UNSET";
    let observedUa = "UNSET";
    const strictKuboStub = http.createServer((req, res) => {
      observedOrigin = req.headers.origin ?? null;
      observedReferer = req.headers.referer ?? null;
      observedUa = req.headers["user-agent"] ?? null;
      if (req.headers.origin || req.headers.referer || String(req.headers["user-agent"] || "").includes("Mozilla")) {
        res.writeHead(403, { "Content-Type": "text/plain" });
        res.end("403 - Forbidden");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ Version: "0.32.1" }));
    });

    await new Promise((resolve) => strictKuboStub.listen(0, "127.0.0.1", resolve));
    const stubPort = strictKuboStub.address().port;

    // Import the REAL frontend/vite.config.js default export (no tautological copy-paste) and run Vite's real proxy
    const { default: viteConfigFactory } = await import("../frontend/vite.config.js");
    const realViteConfig = viteConfigFactory({ mode: "development" });
    const realIpfsRpcProxy = realViteConfig?.server?.proxy?.["/ipfs-rpc"];
    expect(realIpfsRpcProxy).to.be.an("object");
    expect(realIpfsRpcProxy.configure).to.be.a("function");
    expect(realIpfsRpcProxy.rewrite).to.be.a("function");

    const { createServer } = await import("../frontend/node_modules/vite/dist/node/index.js");
    const viteServer = await createServer({
      root: path.resolve("frontend"),
      configFile: false,
      logLevel: "silent",
      server: {
        host: "127.0.0.1",
        port: 0,
        proxy: {
          "/ipfs-rpc": {
            ...realIpfsRpcProxy,
            target: `http://127.0.0.1:${stubPort}`,
          },
        },
      },
    });
    await viteServer.listen();
    const vitePort = viteServer.httpServer.address().port;

    try {
      // 1. Direct call with browser Origin or Mozilla UA fails 403 (confirming real Kubo 0.32.1 behavior)
      const directResp = await fetch(`http://127.0.0.1:${stubPort}/api/v0/version`, {
        method: "POST",
        headers: {
          Origin: `http://127.0.0.1:${vitePort}`,
          "User-Agent": "Mozilla/5.0 Chrome/130.0",
        },
      });
      expect(directResp.status).to.equal(403);

      // 2. Proxied call via Vite /ipfs-rpc with browser Origin + Referer + Mozilla UA returns 200 OK
      const proxiedResp = await fetch(`http://127.0.0.1:${vitePort}/ipfs-rpc/version`, {
        method: "POST",
        headers: {
          Origin: `http://127.0.0.1:${vitePort}`,
          Referer: `http://127.0.0.1:${vitePort}/`,
          "User-Agent": "Mozilla/5.0 Chrome/130.0",
        },
      });
      expect(proxiedResp.status).to.equal(200);
      const body = await proxiedResp.json();
      expect(body.Version).to.equal("0.32.1");
      expect(observedOrigin).to.equal(null);
      expect(observedReferer).to.equal(null);
      expect(observedUa).to.equal("GenoChain-Vite-Proxy/1.0");
    } finally {
      await viteServer.close();
      await new Promise((resolve) => strictKuboStub.close(resolve));
    }
  });

  // =========================================================================
  // F73 (Frontend half): fetchPhenopacketMetadata sends SIWE context for Paused owner datasets
  // =========================================================================
  it("F73: fetchPhenopacketMetadata forwards SIWE signer/dataId context for owner Paused fetch while useGenomicCatalog remains fail-closed", async function () {
    const [ownerSigner] = await ethers.getSigners();
    const samplePheno = JSON.stringify({
      id: "GENO-PAUSED-OWNER-1",
      metaData: { phenopacketSchemaVersion: "2.0.0" },
      subject: { id: "ANON_abcdef0123456789" },
    });
    const phenoBytes = new TextEncoder().encode(samplePheno);
    const expectedHash = ethers.sha256(phenoBytes);
    const cid = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

    let capturedHeaders = null;
    const pausedGateway = http.createServer((req, res) => {
      capturedHeaders = req.headers;
      const hasSig = Boolean(req.headers["x-genochain-signature"]);
      const hasDataId = req.headers["x-genochain-data-id"] === "7";
      const hasAddr =
        String(req.headers["x-genochain-address"] || "").toLowerCase() ===
        ownerSigner.address.toLowerCase();
      if (!hasSig || !hasDataId || !hasAddr) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Dataset #7 is Paused (owner SIWE required)" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(phenoBytes);
    });
    await new Promise((resolve) => pausedGateway.listen(0, "127.0.0.1", resolve));
    const gwPort = pausedGateway.address().port;

    const prevEnvGw = process.env.IPFS_GATEWAY;
    const prevEnvRpc = process.env.IPFS_RPC;
    process.env.IPFS_GATEWAY = `http://127.0.0.1:${gwPort}/ipfs`;
    process.env.IPFS_RPC = "";
    clearLocalIpfsCache();

    try {
      // Unauthenticated call fails closed (403)
      let unauthFailed = false;
      try {
        await fetchPhenopacketMetadata({ metadataCid: cid, expectedMetadataHash: expectedHash });
      } catch {
        unauthFailed = true;
      }
      expect(unauthFailed).to.equal(true);

      // Authenticated owner call passes SIWE headers and succeeds
      const parsed = await fetchPhenopacketMetadata({
        metadataCid: cid,
        expectedMetadataHash: expectedHash,
        signer: ownerSigner,
        account: ownerSigner.address,
        dataId: 7,
        contracts: { registry: { target: "0x0000000000000000000000000000000000001234" } },
      });
      expect(parsed.id).to.equal("GENO-PAUSED-OWNER-1");
      expect(capturedHeaders["x-genochain-data-id"]).to.equal("7");
      expect(capturedHeaders["x-genochain-signature"]).to.match(/^0x[0-9a-fA-F]{130}$/);
    } finally {
      if (prevEnvGw === undefined) delete process.env.IPFS_GATEWAY;
      else process.env.IPFS_GATEWAY = prevEnvGw;
      if (prevEnvRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevEnvRpc;
      clearLocalIpfsCache();
      await new Promise((resolve) => pausedGateway.close(resolve));
    }

    const decryptHookSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useDatasetDecryption.js"), "utf8");
    expect(decryptHookSrc).to.include("signer: activeSigner");
    expect(decryptHookSrc).to.include("dataId: ds.dataId");
    const licensedViewSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/LicensedDatasetsView.jsx"), "utf8");
    expect(licensedViewSrc).to.include('item.status === "Active" || (item.isOwner && item.status === "Paused")');
    const catalogSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useGenomicCatalog.js"), "utf8");
    expect(catalogSrc).to.include('n.status === "Active" || (n.isOwner && n.status === "Paused")');
    expect(catalogSrc).to.not.include("allowPublicGatewayFallback: true");
  });

  // =========================================================================
  // F75: AdminPortal Timelock encoder supports all 12 owner functions & disables direct mutations
  // =========================================================================
  it("F75: AdminPortal Timelock encoder covers all 6 newly added owner functions (12 total) and disables direct mutations under Timelock", async function () {
    expect(TIMELOCK_ACTIONS).to.have.members([
      "setCapsuleDispatcher",
      "disableCapsuleDispatcher",
      "setCommitRevealRequired",
      "setLegacyRegistrationDisabled",
      "setZkVerifier",
      "setGenomicsRegistry",
      "setFaucetConfig",
      "setRequireLabAttestation",
      "setBountyCreationPaused",
      "resolveEscrowDispute",
      "setApprovedLabAttestor",
      "emergencyCancelBounty",
      "setupVerificationKeyV2",
      "mint",
      "rescueTokens",
      "rescueSatelliteTokens",
    ]);

    const regAbi = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/GenomicsRegistryABI.json"), "utf8"));
    const tokAbi = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/GenomicTokenABI.json"), "utf8"));
    const nftAbi = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/GenomicNFTABI.json"), "utf8"));
    const zkAbi = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/GenomicZkVerifierABI.json"), "utf8"));
    const tlAbi = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/GenomicTimelockABI.json"), "utf8"));
    const vkJsonText = fs.readFileSync(path.resolve("frontend/public/zk/verification_key.json"), "utf8");

    const regIface = new ethers.Interface(regAbi);
    const tokIface = new ethers.Interface(tokAbi);
    const nftIface = new ethers.Interface(nftAbi);
    const zkIface = new ethers.Interface(zkAbi);
    const tlIface = new ethers.Interface(tlAbi);

    const addrs = {
      registry: "0x1111111111111111111111111111111111111111",
      token: "0x2222222222222222222222222222222222222222",
      nft: "0x3333333333333333333333333333333333333333",
      zkVerifier: "0x4444444444444444444444444444444444444444",
    };
    const buyerAddr = "0x5555555555555555555555555555555555555555";
    const labAddr = "0x6666666666666666666666666666666666666666";
    const erc20Addr = "0x7777777777777777777777777777777777777777";

    // Test all 6 newly added functions + decode against live Solidity ABIs + wrap in GenomicTimelock.schedule()
    const cases = [
      {
        action: "resolveEscrowDispute",
        opts: { disputeDataIdInput: "4", disputeBuyerInput: buyerAddr, disputeRefundBuyer: true },
        expectedTarget: addrs.registry,
        iface: regIface,
      },
      {
        action: "setApprovedLabAttestor",
        opts: { labAttestorInput: labAddr, labAttestorApproved: false },
        expectedTarget: addrs.zkVerifier,
        iface: zkIface,
      },
      {
        action: "emergencyCancelBounty",
        opts: { cancelBountyIdInput: "3" },
        expectedTarget: addrs.zkVerifier,
        iface: zkIface,
      },
      {
        action: "setupVerificationKeyV2",
        opts: { vkJsonInput: vkJsonText },
        expectedTarget: addrs.zkVerifier,
        iface: zkIface,
      },
      {
        action: "mint",
        opts: { mintToInput: buyerAddr, mintAmountInput: "2500" },
        expectedTarget: addrs.token,
        iface: tokIface,
      },
      {
        action: "rescueTokens",
        opts: { rescueTargetContract: "nft", rescueTokenInput: erc20Addr, rescueToInput: buyerAddr, rescueAmountInput: "15" },
        expectedTarget: addrs.nft,
        iface: nftIface,
      },
    ];

    for (const c of cases) {
      const encoded = encodeTimelockAdminAction({
        action: c.action,
        addresses: addrs,
        ...c.opts,
      });
      expect(encoded.target).to.equal(c.expectedTarget);
      const parsedInner = c.iface.parseTransaction({ data: encoded.innerCalldata });
      expect(parsedInner.name).to.equal(c.action);
      const schedData = tlIface.encodeFunctionData("schedule", [
        encoded.target,
        0n,
        encoded.innerCalldata,
        ethers.ZeroHash,
        ethers.id(`WAVE4_${c.action}`),
        172800n,
      ]);
      const parsedSched = tlIface.parseTransaction({ data: schedData });
      expect(parsedSched.name).to.equal("schedule");
      expect(parsedSched.args[2]).to.equal(encoded.innerCalldata);
    }

    // Verify AdminPortal UI disables direct mutation buttons when Timelock-governed & inspects all 4 owners
    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    expect(adminSrc).to.include("registryTimelockLocked");
    expect(adminSrc).to.include("tokenTimelockLocked");
    expect(adminSrc).to.include("zkTimelockLocked");
    expect(adminSrc).to.include("splitOwnershipDetected");
    expect(adminSrc).to.include('disabled={busyAction === "dispatcher" || registryTimelockLocked}');
    expect(adminSrc).to.include('disabled={busyAction === "mint" || tokenTimelockLocked}');
    expect(adminSrc).to.include('disabled={busyAction.startsWith("zk-lab-") || zkTimelockLocked}');
    expect(adminSrc).to.include('disabled={busyAction.startsWith("dispute-") || registryTimelockLocked}');
    expect(adminSrc).to.include("adminTimelockDirectDisabledHint");
  });

  // =========================================================================
  // F80: All 6 tRef.current() keys exist in EN/VI and i18n_parity.mjs catches tRef.current()
  // =========================================================================
  it("F80: defines all 6 faucet-voucher tRef.current() keys in EN & VI and upgrades i18n_parity.mjs to catch missing tRef.current() keys", function () {
    const requiredKeys = [
      "faucetVoucherRequiredToast",
      "faucetVoucherInvalidInput",
      "faucetVoucherClaimingMsg",
      "faucetVoucherInvalidErr",
      "faucetVoucherExpiredErr",
      "faucetVoucherUsedErr",
    ];
    for (const k of requiredKeys) {
      expect(en[k], `Missing EN key ${k}`).to.be.a("string").and.not.be.empty;
      expect(vi[k], `Missing VI key ${k}`).to.be.a("string").and.not.be.empty;
      expect(en[k]).to.not.equal(vi[k]);
    }

    // Run real scripts/audit/i18n_parity.mjs against live repo (must pass)
    const liveRun = spawnSync(process.execPath, [path.resolve("scripts/audit/i18n_parity.mjs")], {
      encoding: "utf8",
    });
    expect(liveRun.status, liveRun.stdout + liveRun.stderr).to.equal(0);

    // Negative probe: missing tRef.current("unregisteredRuntimeKeyProbe") MUST fail i18n_parity.mjs
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "genochain_f80_i18n_"));
    try {
      fs.mkdirSync(path.join(tmpRoot, "i18n", "locales"), { recursive: true });
      fs.writeFileSync(path.join(tmpRoot, "i18n", "locales", "en.js"), 'export const en = { okKey: "OK" };\n');
      fs.writeFileSync(path.join(tmpRoot, "i18n", "locales", "vi.js"), 'export const vi = { okKey: "Duoc" };\n');
      fs.writeFileSync(
        path.join(tmpRoot, "sample.jsx"),
        'export function Demo({ tRef }) { return tRef.current("unregisteredRuntimeKeyProbe"); }\n'
      );
      const negRun = spawnSync(process.execPath, [path.resolve("scripts/audit/i18n_parity.mjs"), tmpRoot], {
        encoding: "utf8",
      });
      expect(negRun.status).to.equal(1);
      expect(negRun.stdout + negRun.stderr).to.include("unregisteredRuntimeKeyProbe");
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // F74: waitForCommitRevealNextBlock restricts evm_mine strictly to local chains (31337/1337)
  // =========================================================================
  it("F74: waitForCommitRevealNextBlock never calls evm_mine on live chains (11155111) and calls it only on local dev chains (31337)", async function () {
    // 1. Live Sepolia provider: must NEVER invoke evm_mine
    const sepoliaRpcCalls = [];
    let sepoliaBlock = 100;
    const sepoliaProvider = {
      getNetwork: async () => ({ chainId: 11155111n }),
      getBlockNumber: async () => {
        const current = sepoliaBlock;
        sepoliaBlock += 1; // Advances naturally on 2nd poll
        return current;
      },
      send: async (method) => {
        sepoliaRpcCalls.push(method);
        return null;
      },
    };
    const nextSepoliaBlock = await waitForCommitRevealNextBlock(sepoliaProvider, 100, {
      timeoutMs: 2000,
      pollIntervalMs: 15,
    });
    expect(nextSepoliaBlock).to.be.greaterThan(100);
    expect(sepoliaRpcCalls).to.not.include("evm_mine");

    // 2. Local Hardhat 31337 provider: calls evm_mine cleanly
    const localRpcCalls = [];
    let localBlock = 10;
    const localProvider = {
      getNetwork: async () => ({ chainId: 31337n }),
      getBlockNumber: async () => localBlock,
      send: async (method) => {
        localRpcCalls.push(method);
        if (method === "evm_mine") localBlock += 1;
        return null;
      },
    };
    const nextLocalBlock = await waitForCommitRevealNextBlock(localProvider, 10, {
      timeoutMs: 1000,
      pollIntervalMs: 15,
    });
    expect(nextLocalBlock).to.equal(11);
    expect(localRpcCalls).to.include("evm_mine");
  });

  // =========================================================================
  // F77: Sanitizer PUA/VCF notation hardening + .zkey SHA-256 verification
  // =========================================================================
  it("F77: sanitizeGenomicMetadata preserves A<G>T & resists PUA sentinel collisions, and verifyZkeyIntegrity verifies SHA-256", function () {
    // VCF & nucleotide notation preserved
    expect(sanitizeGenomicMetadata("A<G>T")).to.equal("A<G>T");
    expect(sanitizeGenomicMetadata("A<G>T<C>A")).to.equal("A<G>T<C>A");
    expect(sanitizeGenomicMetadata("C<T>G and <DEL> and <INS>")).to.equal("C<T>G and <DEL> and <INS>");
    // PUA sentinel collision & tag-splice forgery neutralized
    expect(sanitizeGenomicMetadata("\uE000VCF_ALLELE_0\uE001 and <DEL>")).to.equal("\uE000VCF_ALLELE_0\uE001 and <DEL>");
    expect(sanitizeGenomicMetadata("\uE000GENO_VCF_0\uE001 and <INS>")).to.equal("\uE000GENO_VCF_0\uE001 and <INS>");
    expect(sanitizeGenomicMetadata("\uE000GENO_<img src=x>VCF_0\uE001 and <DEL>")).to.equal("\uE000GENO_VCF_0\uE001 and <DEL>");
    expect(sanitizeGenomicMetadata("\uE000<script>alert(1)</script>0\uE001 and <DEL>")).to.equal("\uE0000\uE001 and <DEL>");
    // XSS vectors still 100% stripped
    expect(sanitizeGenomicMetadata('<iframe title="<" srcdoc="<script>alert(1)</script>">bad</iframe>clean')).to.equal("clean");
    expect(sanitizeGenomicMetadata('<img title="A<G>T" src=x onerror=alert(1)>safe')).to.equal("safe");

    // Genuine .zkey SHA-256 verification passes
    const realZkey = new Uint8Array(fs.readFileSync(path.resolve("frontend/public/zk/genomic_variant.zkey")));
    expect(verifyZkeyIntegrity(realZkey)).to.equal(EXPECTED_ZKEY_SHA256);

    // 1-byte tampered .zkey fails closed
    const tampered = new Uint8Array(realZkey);
    tampered[0] ^= 0xff;
    expect(() => verifyZkeyIntegrity(tampered)).to.throw(/integrity check failed/i);

    // Malformed boundary inputs throw descriptive Errors (zero unhandled TypeError)
    for (const bad of [null, undefined, "", 123, {}, new Uint8Array(0)]) {
      expect(() => verifyZkeyIntegrity(bad)).to.throw(/Invalid Groth16 zkey payload/i);
    }

    const dsSrc = fs.readFileSync(path.resolve("frontend/src/services/datasetService.js"), "utf8");
    expect(dsSrc).to.include("verifyZkeyIntegrity(bytes, EXPECTED_ZKEY_SHA256)");
    expect(dsSrc).to.include("terminateGroth16Prover()");
  });

  // =========================================================================
  // F69, F70, F76, F79, F81: Frontend safety, CSP/HSTS, non-reload chainChanged, banners & perf hygiene
  // =========================================================================
  it("F69/F70/F76/F79/F81: verifies EIP-1193 guards, chain-address mismatch block, narrowed CSP+HSTS, independent tamper banner, and perf/a11y fixes", async function () {
    const web3Src = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3Src).to.include('typeof window.ethereum.on === "function"');
    expect(web3Src).to.include('typeof window.ethereum?.removeListener === "function"');
    expect(web3Src).to.include("IS_CHAIN_ADDRESS_MISMATCH");
    expect(web3Src).to.include("guardSigner(");
    expect(web3Src).to.include("setChainEpoch(");
    expect(web3Src).to.not.include("window.location.reload()");
    expect(web3Src).to.include("onChainParsed.e === localParsed.e");

    const datasetCtxSrc = fs.readFileSync(path.resolve("frontend/src/context/DatasetContext.jsx"), "utf8");
    expect(datasetCtxSrc).to.include("chainEpoch");
    const catalogHookSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useGenomicCatalog.js"), "utf8");
    expect(catalogHookSrc).to.include("chainEpoch");

    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    expect(adminSrc).to.include("telemetry.nftOwner");
    expect(adminSrc).to.include("telemetry.timelockAddress || telemetry.registryOwner");

    const vaultSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"), "utf8");
    expect(vaultSrc).to.match(/try\s*\{\s*commHex\s*=\s*computeDonorWitnessCommitment/);

    const appSrc = fs.readFileSync(path.resolve("frontend/src/App.jsx"), "utf8");
    expect(appSrc).to.include('id="metadata-tamper-alert-banner"');
    expect(appSrc).to.include('id="evm-network-alert-banner"');
    expect(appSrc).to.include('id="chain-address-mismatch-banner"');

    const headersSrc = fs.readFileSync(path.resolve("frontend/public/_headers"), "utf8");
    expect(headersSrc).to.include("Strict-Transport-Security: max-age=31536000; includeSubDomains");
    expect(headersSrc).to.include("Referrer-Policy: no-referrer");
    expect(headersSrc).to.include("X-Frame-Options: DENY");
    expect(headersSrc).to.include("Content-Security-Policy: frame-ancestors 'none'");

    const caddySrc = fs.readFileSync(path.resolve("deploy/Caddyfile.example"), "utf8");
    expect(caddySrc).to.include('Content-Security-Policy "default-src \'none\'; frame-ancestors \'none\'');
    expect(caddySrc).to.include('Referrer-Policy "no-referrer"');

    const viteSrc = fs.readFileSync(path.resolve("frontend/vite.config.js"), "utf8");
    expect(viteSrc).to.include("loadEnv(mode, __dirname,");
    expect(viteSrc).to.include("STRICT_CHAIN_ADDRESS_CHECK");
    expect(viteSrc).to.include("VITE_CSP_CONNECT_ALLOWLIST");

    // Live check on frontend/vite.config.js CSP transform: hostile loopback variants MUST be stripped
    const prevChain = process.env.VITE_CHAIN_ID;
    const prevAllow = process.env.VITE_CSP_CONNECT_ALLOWLIST;
    process.env.VITE_CHAIN_ID = "11155111";
    process.env.VITE_CSP_CONNECT_ALLOWLIST =
      "https://127.0.0.2 https://sub.localhost https://0.0.0.0 https://[::ffff:127.0.0.1] http://insecure.example.org https://ipfs.example.org";
    try {
      const { default: viteConfigFactory } = await import("../frontend/vite.config.js");
      const cfg = viteConfigFactory({ mode: "production" });
      const cspPlugin = cfg.plugins.find((p) => p && p.name === "genochain-prod-csp-hardening");
      const rawHtml = fs.readFileSync(path.resolve("frontend/index.html"), "utf8");
      const transformed = cspPlugin.transformIndexHtml(rawHtml);
      expect(transformed).to.include("connect-src 'self' https://ipfs.example.org;");
      expect(transformed).to.not.include("127.0.0.");
      expect(transformed).to.not.include("localhost");
      expect(transformed).to.not.include("0.0.0.0");
      expect(transformed).to.not.include("::ffff");
      expect(transformed).to.not.include("insecure.example.org");
    } finally {
      if (prevChain === undefined) delete process.env.VITE_CHAIN_ID;
      else process.env.VITE_CHAIN_ID = prevChain;
      if (prevAllow === undefined) delete process.env.VITE_CSP_CONNECT_ALLOWLIST;
      else process.env.VITE_CSP_CONNECT_ALLOWLIST = prevAllow;
    }

    const fePkg = JSON.parse(fs.readFileSync(path.resolve("frontend/package.json"), "utf8"));
    expect(fePkg.dependencies || {}).to.not.have.property("blockchain");

    const feedSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/OpenSeaActivityFeed.jsx"), "utf8");
    expect(feedSrc).to.include("runWithConcurrency");
    expect(feedSrc).to.not.include("AccessEscrowCreated");

    const coverSrc = fs.readFileSync(path.resolve("frontend/src/components/common/GenomicVisualCover.jsx"), "utf8");
    expect(coverSrc).to.include("setImgError(false)");

    const studioSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"), "utf8");
    expect(studioSrc).to.include("reader.onerror");
    expect(studioSrc.indexOf('id="genomic-file-input"')).to.be.lessThan(studioSrc.indexOf("drag-drop-zone"));

    const baseCss = fs.readFileSync(path.resolve("frontend/src/styles/base.css"), "utf8");
    expect(baseCss).to.include("@keyframes pulseBeacon");
  });

  // =========================================================================
  // F82, F84, F85, F86, F87: CI parity, audit truthfulness, measured ZK gas & INV-12 honesty
  // =========================================================================
  it("F82/F84/F85/F86/F87: verifies CI Circom parity + pipefail + real root deps, audit script honesty, exact ZK gas, and zero trapdoor-free overclaims", function () {
    const rootPkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
    expect(Object.keys(rootPkg.dependencies || {}).length).to.be.at.least(6);

    for (const wf of [".github/workflows/ci.yml", ".github/workflows/security_ci.yml"]) {
      const yml = fs.readFileSync(path.resolve(wf), "utf8");
      expect(yml, wf).to.include("set -euo pipefail");
      expect(yml, wf).to.include("node scripts/zk/verify_circom_r1cs_parity.mjs");
      expect(yml, wf).to.include("python scripts/deploy/sync_abis.py --check");
      expect(yml, wf).to.include("npm audit --audit-level=critical");
    }

    const uiSuiteSrc = fs.readFileSync(path.resolve("scripts/audit/ui_ux_adversarial_suite.mjs"), "utf8");
    expect(uiSuiteSrc).to.include("STATIC JSX / CSS / ARIA / WEB3 PATTERN SUITE");
    expect(uiSuiteSrc).to.not.include("Stylelint • Memlab");

    const axeSrc = fs.readFileSync(path.resolve("scripts/audit/audit_ui_ux_axe.py"), "utf8");
    expect(axeSrc).to.include("incomplete_count");
    expect(axeSrc).to.include('if os.name == "nt"');

    const e2eSrc = fs.readFileSync(path.resolve("scripts/audit/e2e_fullstack_playwright.py"), "utf8");
    expect(e2eSrc).to.include("--private-key-file");
    expect(e2eSrc).to.not.include('"--private-key"');

    const syncAbisSrc = fs.readFileSync(path.resolve("scripts/deploy/sync_abis.py"), "utf8");
    expect(syncAbisSrc).to.include("--check");

    // F84 / TEST-01: Zero clinical cancer-gene strings in tracked test/ files (fail-closed git grep status & stderr checks)
    const clinicalGeneProbe = ["BRCA", "1"].join("");
    const brcaHits = spawnSync("git", ["grep", "-n", clinicalGeneProbe, "test/"], { encoding: "utf8" });
    expect(brcaHits.error, `git grep failed to spawn: ${brcaHits.error?.message}`).to.equal(undefined);
    expect([0, 1], `Unexpected git grep exit status: ${brcaHits.status}`).to.include(brcaHits.status);
    expect((brcaHits.stderr || "").trim(), `Unexpected git grep stderr: ${brcaHits.stderr}`).to.equal("");
    expect((brcaHits.stdout || "").trim()).to.equal("");
    expect(brcaHits.status, "Expected git grep exit status 1 (0 matches)").to.equal(1);

    // F86 & F87: Accurate empirically measured ZK gas & zero "trapdoor-free" / "không trapdoor" overclaims in docs
    const readme = fs.readFileSync(path.resolve("README.md"), "utf8");
    const rubric = fs.readFileSync(path.resolve("docs/specs/01_project_rubric.md"), "utf8");
    const masterRpt = fs.readFileSync(path.resolve("docs/reports/08_project_master_audit_and_architecture_report.md"), "utf8");
    const checklist = fs.readFileSync(path.resolve("docs/specs/03_evaluation_checklist.md"), "utf8");
    const prodRubric = fs.readFileSync(path.resolve("docs/specs/06_production_readiness_rubric.md"), "utf8");
    const techArch = fs.readFileSync(path.resolve("docs/specs/05_technical_architecture_and_stack_selection.md"), "utf8");

    expect(readme).to.include("481,574 gas");
    expect(rubric).to.include("481,574 gas");
    expect(readme).to.not.include("215,000");
    expect(rubric).to.not.include("215,000");

    for (const docText of [readme, rubric, masterRpt, checklist, prodRubric, techArch]) {
      expect(docText.toLowerCase()).to.not.include("trapdoor-free");
      expect(docText.toLowerCase()).to.not.include("không trapdoor");
    }
    expect(readme).to.include("Oracle Phòng Xét Nghiệm Ngoài Chuỗi");
    expect(readme).to.include("Optional Custodial Dispatcher");
    expect(readme).to.include("Forward-Only SIWE Revocation");
    expect(techArch).to.include("Threat Model Trust Roots");
  });
});
