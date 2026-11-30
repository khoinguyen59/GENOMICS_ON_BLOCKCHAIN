import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {
  computeIpfsCidV0,
  computeIpfsCidV1,
  uploadEncryptedRawData,
  uploadEncryptedSummaryReport,
  uploadPhenopacketMetadata,
  uploadToPrivateGateway,
  pinFileToKubo,
  pinFileToPinata,
  retrieveFromIpfs,
  setPinataJwt,
  getPinataJwt,
  setPinataDualMode,
  isPinataDualModeEnabled,
  setKuboRpcEndpoint,
  setKuboGatewayEndpoint,
  clearLocalIpfsCache,
  verifyUploadedCidMatchesBytes,
  verifyKuboPrivateNetworkConfig,
  recordStagedOrphanUpload,
  clearStagedOrphanUpload,
  getStagedOrphanUploads,
  gcUnreferencedOrphanPins,
  recordMintSessionUploadReceipt,
  clearMintSessionUploadReceipt,
  checkAndHoldLocalKuboMintSessionPins,
  checkLocalKuboPinsReadOnly,
  isExplicitNonexistentTokenRevert,
  hasActiveLocalMintSessionForMultihash,
} from "../ipfs/pinata_uploader.js";
import { clearKuboLocalRefsCache, withMultihashPinMutex } from "../ipfs/kubo_client.js";
import {
  clearVaultMemoryCache,
  computeDataHash,
  encryptGenomicData,
  exportPublicKey,
  generateAsymmetricKeyPair,
  getAllCohortBlindSaltsPersistent,
  loadCohortBlindSaltPersistent,
  savePersistentKeyPair,
} from "../crypto/client_crypto.js";
import {
  clearBlindTagsMemoryStore,
  loadBlindTagsFromMemory,
} from "../frontend/src/utils/blindTagMemoryStore.js";
import {
  publishGenomicDataset,
  buildInflightMintScopeKey,
  readInflightMintTxRecord,
  writeInflightMintTxRecord,
  withInflightMintTxLock,
  reconcileInflightMintTx,
  verifyRegisteredBundleAvailabilityReadOnly,
  computePlaintextFingerprint,
} from "../frontend/src/services/datasetService.js";

describe("Cluster C8 — IPFS Client Pipeline, Vite Proxy CSRF & Pinata RAM Isolation (IPFS-01..06)", function () {
  this.timeout(120000);

  let ethers;
  let owner, donor1, attacker;
  let token, nft, registry;

  before(async function () {
    ({ ethers } = await hre.network.create());
    [owner, donor1, attacker] = await ethers.getSigners();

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
  });

  afterEach(function () {
    setPinataDualMode(false);
    setPinataJwt("");
    setKuboRpcEndpoint("http://127.0.0.1:5001");
    setKuboGatewayEndpoint("http://127.0.0.1:8080");
    clearLocalIpfsCache();
    clearKuboLocalRefsCache();
  });

  it("IPFS-06: shared-CID 2-dataset mint cancellation preserves Dataset #1 readability and GC only removes authorized 0-ref orphans", async function () {
    const pinnedBlocks = new Map();
    const unpinnedLog = [];

    const kuboServer = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (req.method === "POST" && url.pathname === "/api/v0/add") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const rawReq = Buffer.concat(chunks);
        // Extract raw payload from multipart FormData boundary
        const marker = Buffer.from("\r\n\r\n");
        const headerEnd = rawReq.indexOf(marker);
        const trailingBoundary = rawReq.lastIndexOf(Buffer.from("\r\n--"));
        const fileBytes =
          headerEnd !== -1 && trailingBoundary > headerEnd + 4
            ? new Uint8Array(rawReq.subarray(headerEnd + 4, trailingBoundary))
            : new Uint8Array(rawReq);
        const cid = await computeIpfsCidV0(fileBytes);
        pinnedBlocks.set(cid, fileBytes);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Hash: cid, Size: String(fileBytes.byteLength) }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/cat") {
        const cid = url.searchParams.get("arg") || "";
        if (!pinnedBlocks.has(cid)) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ Message: "not pinned" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.from(pinnedBlocks.get(cid)));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/pin/rm") {
        const cid = url.searchParams.get("arg") || "";
        unpinnedLog.push(cid);
        pinnedBlocks.delete(cid);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Pins: [cid] }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/refs/local") {
        const lines = Array.from(pinnedBlocks.keys()).map((Ref) => JSON.stringify({ Ref })).join("\n");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(lines);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise((r) => kuboServer.listen(0, "127.0.0.1", r));
    const kuboPort = kuboServer.address().port;
    const kuboRpc = `http://127.0.0.1:${kuboPort}`;
    const prevIpfsRpc = process.env.IPFS_RPC;
    process.env.IPFS_RPC = kuboRpc;
    setKuboRpcEndpoint(kuboRpc);

    try {
      // 1. Mint Dataset #1 successfully
      const encRaw = await encryptGenomicData("VCF_SHARED_COHORT_PAYLOAD_V1");
      const encSum = await encryptGenomicData("PDF_SUMMARY_PAYLOAD_V1");
      const metaObj = { id: "SEED_SHARED_01", metaData: { phenopacketSchemaVersion: "2.0.0" } };
      const metaBytes = new TextEncoder().encode(JSON.stringify(metaObj, null, 2));
      const metaHash = await computeDataHash(metaBytes);

      const upRaw1 = await uploadEncryptedRawData(encRaw.payload, "cohort_raw", null, { kuboRpc });
      const upSum1 = await uploadEncryptedSummaryReport(encSum.payload, "cohort_report", null, { kuboRpc });
      const upMeta1 = await uploadPhenopacketMetadata(metaObj, null, { kuboRpc });

      await (
        await registry.connect(donor1).registerGenomicDataBundle(
          [encRaw.rawDataHash, encSum.rawDataHash, metaHash],
          [upRaw1.cid, upSum1.cid, upMeta1.cid, `ipfs://${upMeta1.cid}`],
          ethers.parseEther("25"),
          30 * 86400,
          1000,
          []
        )
      ).wait();
      expect(await registry.dataCount()).to.equal(1n);

      // 2. Mint attempt #2 reuses upRaw1.cid & upSum1.cid PLUS uploads a new unreferenced orphan metadata CID,
      //    then user cancels/rejects the transaction before on-chain registration!
      const orphanMetaObj = { id: "CANCELLED_MINT_02", metaData: { phenopacketSchemaVersion: "2.0.0" } };
      const upOrphanMeta = await uploadPhenopacketMetadata(orphanMetaObj, null, { kuboRpc });
      recordStagedOrphanUpload(donor1.address, [upRaw1.cid, upSum1.cid, upOrphanMeta.cid]);

      // Simulate user wallet cancellation: zero automatic pin/rm must have occurred!
      expect(unpinnedLog).to.deep.equal([]);
      expect(getStagedOrphanUploads(donor1.address)).to.include(upRaw1.cid);
      expect(getStagedOrphanUploads(donor1.address)).to.include(upOrphanMeta.cid);

      // Dataset #1 MUST remain 100% readable & cryptographically intact
      const fetchedRawBeforeGc = await retrieveFromIpfs(upRaw1.cid, undefined, {
        bypassCache: true,
        expectedSha256: encRaw.rawDataHash,
      });
      expect(Buffer.from(fetchedRawBeforeGc).equals(Buffer.from(encRaw.payload))).to.equal(true);

      // 3. Unauthorized third-party caller cannot GC donor1's staged orphan pins
      const attackerGc = await gcUnreferencedOrphanPins({
        account: attacker.address,
        registry,
        nft,
        kuboRpc,
        candidateCids: [upRaw1.cid, upOrphanMeta.cid],
      });
      expect(attackerGc.removed).to.deep.equal([]);
      expect(attackerGc.skippedUnauthorized).to.deep.equal([upRaw1.cid, upOrphanMeta.cid]);
      expect(pinnedBlocks.has(upOrphanMeta.cid)).to.equal(true);

      // 4. Authorized uploader runs GC: shared CIDs (upRaw1.cid, upSum1.cid) are protected (`skippedReferenced`),
      //    while ONLY the 0-reference `upOrphanMeta.cid` is unpinned!
      const ownerGc = await gcUnreferencedOrphanPins({
        account: donor1.address,
        registry,
        nft,
        kuboRpc,
      });
      expect(ownerGc.removed).to.deep.equal([upOrphanMeta.cid]);
      expect(ownerGc.skippedReferenced).to.include(upRaw1.cid);
      expect(ownerGc.skippedReferenced).to.include(upSum1.cid);
      expect(pinnedBlocks.has(upOrphanMeta.cid)).to.equal(false);
      expect(pinnedBlocks.has(upRaw1.cid)).to.equal(true);

      // Dataset #1 is STILL 100% readable after orphan GC!
      const fetchedRawAfterGc = await retrieveFromIpfs(upRaw1.cid, undefined, {
        bypassCache: true,
        expectedSha256: encRaw.rawDataHash,
      });
      expect(Buffer.from(fetchedRawAfterGc).equals(Buffer.from(encRaw.payload))).to.equal(true);

      // Also verify dead cacheLocalIpfsContent calls were removed from deploy.js
      const deploySrc = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
      expect(deploySrc).to.not.include("cacheLocalIpfsContent");

      // F-12: Verify IpfsSettingsModal wires gcUnreferencedOrphanPins
      const ipfsModalSrc = fs.readFileSync(path.resolve("frontend/src/components/modals/IpfsSettingsModal.jsx"), "utf8");
      expect(ipfsModalSrc).to.include("gcUnreferencedOrphanPins");
      expect(ipfsModalSrc).to.include("btn-ipfs-gc-orphans");

      // F-07: Verify gcUnreferencedOrphanPins queries nft.tokenURI(d.tokenId), NOT nft.tokenURI(id), when tokenId !== id
      const nonMatchingMetaCid = await computeIpfsCidV0(new TextEncoder().encode("TOKEN_URI_NON_MATCHING_ID_99"));
      pinnedBlocks.set(nonMatchingMetaCid, new TextEncoder().encode("TOKEN_URI_NON_MATCHING_ID_99"));
      recordStagedOrphanUpload(donor1.address, [nonMatchingMetaCid]);
      const queriedTokenIds = [];
      const shiftedRegistryStub = {
        dataCount: async () => 1n,
        getGenomicData: async (id) => ({
          dataId: id,
          tokenId: 99n,
          rawCiphertextCid: upRaw1.cid,
          summaryCiphertextCid: upSum1.cid,
          metadataCid: upMeta1.cid,
        }),
      };
      const shiftedNftStub = {
        tokenURI: async (tid) => {
          queriedTokenIds.push(BigInt(tid));
          if (BigInt(tid) === 99n) return `ipfs://${nonMatchingMetaCid}`;
          throw new Error("ERC721NonexistentToken");
        },
      };
      const shiftedGc = await gcUnreferencedOrphanPins({
        account: donor1.address,
        registry: shiftedRegistryStub,
        nft: shiftedNftStub,
        kuboRpc,
        candidateCids: [nonMatchingMetaCid],
      });
      expect(queriedTokenIds).to.deep.equal([99n]);
      expect(shiftedGc.removed).to.deep.equal([]);
      expect(shiftedGc.skippedReferenced).to.include(nonMatchingMetaCid);

      // Verify positional GenomicData tuple [dataId, tokenId, currentOwner, rawDataHash, rawCid, sumCid, metaCid, ...] protects all 3 CIDs
      recordStagedOrphanUpload(donor1.address, [upRaw1.cid, upSum1.cid, upMeta1.cid]);
      const positionalRegistryStub = {
        dataCount: async () => 1n,
        getGenomicData: async (id) => [
          BigInt(id),
          99n,
          donor1.address,
          encRaw.rawDataHash,
          upRaw1.cid,
          upSum1.cid,
          upMeta1.cid,
          100n,
          86400n,
          0n,
          0n,
          1n,
        ],
      };
      const tupleGc = await gcUnreferencedOrphanPins({
        account: donor1.address,
        registry: positionalRegistryStub,
        nft: null,
        kuboRpc,
        candidateCids: [upRaw1.cid, upSum1.cid, upMeta1.cid],
      });
      expect(tupleGc.removed).to.deep.equal([]);
      expect(tupleGc.skippedReferenced).to.include.members([upRaw1.cid, upSum1.cid, upMeta1.cid]);
    } finally {
      if (prevIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpc;
      await new Promise((r) => kuboServer.close(r));
    }
  });

  it("IPFS-04: personal Pinata JWT is held strictly in volatile RAM (0 sessionStorage/localStorage) and wiped on reload", async function () {
    const origWindow = globalThis.window;
    const sessionMap = new Map([["GENO_PINATA_JWT", "stale-session-jwt"]]);
    const localMap = new Map([["GENO_PINATA_JWT", "stale-local-jwt"]]);
    globalThis.window = {
      sessionStorage: {
        getItem: (k) => (sessionMap.has(k) ? sessionMap.get(k) : null),
        setItem: (k, v) => sessionMap.set(k, String(v)),
        removeItem: (k) => sessionMap.delete(k),
      },
      localStorage: {
        getItem: (k) => (localMap.has(k) ? localMap.get(k) : null),
        setItem: (k, v) => localMap.set(k, String(v)),
        removeItem: (k) => localMap.delete(k),
      },
    };
    try {
      setPinataJwt("eyJhbGciOiJIUzI1NiJ9.volatile_user_token.sig");
      expect(getPinataJwt()).to.equal("eyJhbGciOiJIUzI1NiJ9.volatile_user_token.sig");
      expect(sessionMap.has("GENO_PINATA_JWT")).to.equal(false);
      expect(localMap.has("GENO_PINATA_JWT")).to.equal(false);

      // Simulate browser page reload by evaluating a fresh ESM module instance
      const reloadedMod = await import(`../ipfs/pinata_client.js?reload=${Date.now()}`);
      expect(reloadedMod.getPinataJwt()).to.equal(null);
      expect(reloadedMod.isPinataDualModeEnabled()).to.equal(false);
    } finally {
      globalThis.window = origWindow;
    }
  });

  it("IPFS-01 & IPFS-05: enforces symmetric Upload <-> Retrieve source policy and rejects spoofed CIDs from Kubo, Pinata & Private Gateway", async function () {
    const payload = new TextEncoder().encode("SYMMETRIC_POLICY_AND_CID_VERIFICATION_PAYLOAD");
    const validCidV0 = await computeIpfsCidV0(payload);
    const validCidV1 = await computeIpfsCidV1(payload, { codec: 0x55 });
    const spoofedCid = await computeIpfsCidV0(new TextEncoder().encode("DIFFERENT_TAMPERED_CONTENT"));

    expect(await verifyUploadedCidMatchesBytes(validCidV0, payload)).to.equal(true);
    expect(await verifyUploadedCidMatchesBytes(validCidV1, payload)).to.equal(true);
    expect(await verifyUploadedCidMatchesBytes(spoofedCid, payload)).to.equal(false);

    const origFetch = globalThis.fetch;
    try {
      // 1. Default Private Mode: Kubo offline -> BOTH Upload and Retrieve fail closed with 0 Pinata calls
      let pinataCalls = 0;
      globalThis.fetch = async (url) => {
        if (String(url).includes("pinata.cloud")) {
          pinataCalls += 1;
          return new Response(JSON.stringify({ IpfsHash: validCidV0 }), { status: 200 });
        }
        throw new Error("Kubo offline");
      };

      setPinataDualMode(false);
      setPinataJwt("eyJhbGciOiJIUzI1NiJ9.unused_in_private_mode.sig");

      let upFailed = false;
      try {
        await uploadEncryptedRawData(payload, "cohort_raw", "eyJhbGciOiJIUzI1NiJ9.unused.sig", {
          kuboRpc: "http://127.0.0.1:59999",
        });
      } catch (err) {
        upFailed = Boolean(err?.privateGatewayFailClosed);
      }
      expect(upFailed).to.equal(true);
      expect(pinataCalls).to.equal(0);

      let retFailed = false;
      try {
        await retrieveFromIpfs(validCidV0, "https://gateway.pinata.cloud/ipfs", { bypassCache: true });
      } catch (err) {
        retFailed = Boolean(err?.privateGatewayFailClosed);
      }
      expect(retFailed).to.equal(true);
      expect(pinataCalls).to.equal(0);

      // 2. Explicit 2-way Pinata Dual Mode: BOTH Upload and Retrieve work symmetrically with CID verification
      setPinataDualMode(true);
      globalThis.fetch = async (url) => {
        const s = String(url);
        if (s.includes("api.pinata.cloud/pinning/pinFileToIPFS")) {
          pinataCalls += 1;
          return new Response(JSON.stringify({ IpfsHash: validCidV0 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (s.includes("gateway.pinata.cloud/ipfs/")) {
          pinataCalls += 1;
          return new Response(payload, {
            status: 200,
            headers: { "content-type": "application/octet-stream" },
          });
        }
        throw new Error("Local Kubo offline");
      };

      const dualUp = await uploadEncryptedRawData(payload, "cohort_raw", null, {
        kuboRpc: "http://127.0.0.1:59999",
      });
      expect(dualUp.cid).to.equal(validCidV0);
      expect(dualUp.pinnedOn).to.equal("pinata-cloud");

      const dualFetched = await retrieveFromIpfs(validCidV0, "https://gateway.pinata.cloud/ipfs", {
        bypassCache: true,
      });
      expect(Buffer.from(dualFetched).equals(Buffer.from(payload))).to.equal(true);
      expect(pinataCalls).to.equal(2);

      // 3. Spoofed CID rejection across Kubo, Pinata, and Private Gateway (IPFS-05)
      globalThis.fetch = async (url) => {
        const s = String(url);
        const body = s.includes("pinata.cloud")
          ? { IpfsHash: spoofedCid }
          : s.includes("/api/v0/add")
            ? { Hash: spoofedCid }
            : { cid: spoofedCid, size: payload.byteLength };
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      };

      for (const fn of [
        () => pinFileToKubo(payload, "cohort_raw.enc", "application/octet-stream", "http://127.0.0.1:5001"),
        () => pinFileToPinata(payload, "cohort_raw.enc", "application/octet-stream", "jwt-token"),
        () =>
          uploadToPrivateGateway(payload, "cohort_raw.enc", "application/octet-stream", {
            customGateway: "https://gw.genochain.example",
            signer: donor1,
            registryAddress: registry.target,
            chainId: 31337,
          }),
      ]) {
        let spoofCaught = null;
        try {
          await fn();
        } catch (err) {
          spoofCaught = err;
        }
        expect(spoofCaught, "Spoofed server CID must be rejected").to.not.equal(null);
        expect(spoofCaught.tampered).to.equal(true);
      }
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("IPFS-02: Vite /ipfs-rpc proxy allows actual configured same-origin (localhost:3000 / 127.0.0.1:<port>) and returns 403 for cross-origin", async function () {
    let kuboHitCount = 0;
    const kuboStub = http.createServer((req, res) => {
      kuboHitCount += 1;
      if (req.headers.origin || req.headers.referer || String(req.headers["user-agent"] || "").includes("Mozilla")) {
        res.writeHead(403, { "Content-Type": "text/plain" });
        res.end("403 Kubo CSRF");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ Version: "0.32.1" }));
    });
    await new Promise((r) => kuboStub.listen(0, "127.0.0.1", r));
    const stubPort = kuboStub.address().port;

    const { default: viteConfigFactory, isAllowedViteProxyRequest } = await import("../frontend/vite.config.js");
    const devCfg = viteConfigFactory({ mode: "development" });
    expect(devCfg.server.port).to.equal(3000);
    expect(isAllowedViteProxyRequest({ method: "POST", headers: { origin: "http://localhost:3000" } }, 3000)).to.equal(true);
    expect(isAllowedViteProxyRequest({ method: "POST", headers: { origin: "http://127.0.0.1:3000" } }, 3000)).to.equal(true);
    expect(isAllowedViteProxyRequest({ method: "POST", headers: { origin: "http://[::1]:3000" } }, 3000)).to.equal(true);
    expect(isAllowedViteProxyRequest({ method: "POST", headers: { origin: "http://evil.localhost:3000" } }, 3000)).to.equal(false);
    expect(isAllowedViteProxyRequest({ method: "POST", headers: { origin: "http://sub.evil.localhost:3000" } }, 3000)).to.equal(false);
    expect(isAllowedViteProxyRequest({ method: "POST", headers: { origin: "https://evil.example" } }, 3000)).to.equal(false);
    expect(isAllowedViteProxyRequest({ method: "POST", headers: { origin: "http://localhost:8888" } }, 3000)).to.equal(false);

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
            ...devCfg.server.proxy["/ipfs-rpc"],
            target: `http://127.0.0.1:${stubPort}`,
          },
        },
      },
    });
    await viteServer.listen();
    const vitePort = viteServer.httpServer.address().port;

    try {
      // Cross-origin attacks MUST return 403 without ever hitting Kubo
      for (const badHeaders of [
        { Origin: "https://evil.example", "User-Agent": "Mozilla/5.0" },
        { Origin: "null", "User-Agent": "Mozilla/5.0" },
        { Origin: `http://localhost:${vitePort + 1}`, "User-Agent": "Mozilla/5.0" },
        { Origin: `http://localhost:${vitePort}`, "Sec-Fetch-Site": "cross-site", "User-Agent": "Mozilla/5.0" },
        { Referer: "https://evil.example/csrf.html", "User-Agent": "Mozilla/5.0" },
      ]) {
        const badRes = await fetch(`http://127.0.0.1:${vitePort}/ipfs-rpc/version`, {
          method: "POST",
          headers: badHeaders,
        });
        expect(badRes.status).to.equal(403);
      }
      expect(kuboHitCount).to.equal(0);

      // Legitimate same-origin localhost & 127.0.0.1 requests succeed 200 OK
      for (const goodOrigin of [`http://localhost:${vitePort}`, `http://127.0.0.1:${vitePort}`]) {
        const okRes = await fetch(`http://127.0.0.1:${vitePort}/ipfs-rpc/version`, {
          method: "POST",
          headers: {
            Origin: goodOrigin,
            "Sec-Fetch-Site": "same-origin",
            "User-Agent": "Mozilla/5.0",
          },
        });
        expect(okRes.status).to.equal(200);
      }
      expect(kuboHitCount).to.equal(2);
    } finally {
      await viteServer.close();
      await new Promise((r) => kuboStub.close(r));
    }
  });

  it("IPFS-03: verifyKuboPrivateNetworkConfig fails closed on public Bootstrap/DHT/peers and passes on isolated PNET config", async function () {
    let daemonConfig = {
      Bootstrap: ["/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"],
      Routing: { Type: "dht" },
    };
    let daemonPeers = [{ Peer: "12D3KooWPublicPeer" }];

    const kuboCfgStub = http.createServer((req, res) => {
      if (req.url === "/api/v0/config/show") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(daemonConfig));
        return;
      }
      if (req.url === "/api/v0/swarm/peers") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Peers: daemonPeers }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => kuboCfgStub.listen(0, "127.0.0.1", r));
    const rpc = `http://127.0.0.1:${kuboCfgStub.address().port}`;

    try {
      let caught = null;
      try {
        await verifyKuboPrivateNetworkConfig(rpc, { failClosed: true });
      } catch (err) {
        caught = err;
      }
      expect(caught).to.not.equal(null);
      expect(caught.publicKuboDetected).to.equal(true);

      // Isolated PNET configuration passes cleanly
      daemonConfig = { Bootstrap: [], Routing: { Type: "none" } };
      daemonPeers = [];
      const pnetOk = await verifyKuboPrivateNetworkConfig(rpc, { failClosed: true });
      expect(pnetOk).to.deep.equal({
        verified: true,
        isolated: true,
        bootstrapCount: 0,
        routingType: "none",
        peersCount: 0,
      });
    } finally {
      await new Promise((r) => kuboCfgStub.close(r));
    }
  });

  it("CP-3 / IPFS-03: fails closed when /api/v0/swarm/peers errors, returns non-OK, or returns malformed JSON, and removes hardcoded allowMinimalStub from deploy.js & live_execution_e2e.mjs", async function () {
    let peersMode = "500";
    const badPeersStub = http.createServer((req, res) => {
      if (req.url === "/api/v0/config/show") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Bootstrap: [], Routing: { Type: "none" } }));
        return;
      }
      if (req.url === "/api/v0/swarm/peers") {
        if (peersMode === "500") {
          res.writeHead(500, { "Content-Type": "text/plain" });
          res.end("internal error");
          return;
        }
        if (peersMode === "404") {
          res.writeHead(404, { "Content-Type": "text/plain" });
          res.end("not found");
          return;
        }
        if (peersMode === "malformed") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ unexpected: true }));
          return;
        }
        res.destroy();
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => badPeersStub.listen(0, "127.0.0.1", r));
    const rpc = `http://127.0.0.1:${badPeersStub.address().port}`;
    try {
      for (const mode of ["500", "404", "malformed", "drop"]) {
        peersMode = mode;
        const nonThrowing = await verifyKuboPrivateNetworkConfig(rpc, { failClosed: false });
        expect(nonThrowing.isolated, `mode=${mode} must NOT assume peersCount=0`).to.equal(false);
        expect(nonThrowing.peersCount).to.equal(-1);

        let threw = false;
        try {
          await verifyKuboPrivateNetworkConfig(rpc, { failClosed: true });
        } catch (err) {
          threw = Boolean(err?.publicKuboDetected);
        }
        expect(threw, `mode=${mode} must throw publicKuboDetected when failClosed=true`).to.equal(true);
      }
    } finally {
      await new Promise((r) => badPeersStub.close(r));
    }

    const deploySrc = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
    const e2eSrc = fs.readFileSync(path.resolve("scripts/demo/live_execution_e2e.mjs"), "utf8");
    expect(deploySrc).to.not.include("allowMinimalStub: true");
    expect(e2eSrc).to.not.include("allowMinimalStub: true");
  });

  it("CP-3 / IPFS-06 (Local Kubo Scenarios A/B/C/D): enforces composite (mintSessionId, cid) isolation, finite maxCommitHoldSec, GC-safe commit-reveal resume recovery, and atomic per-multihash Resume <-> GC mutex", async function () {
    const pinnedBlobs = new Map();
    const pinnedSet = new Set();
    let addCalls = 0;

    const localKubo = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (req.method === "POST" && url.pathname === "/api/v0/version") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Version: "0.32.1" }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/add") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const rawBody = Buffer.concat(chunks);
        const hdrEnd = rawBody.indexOf(Buffer.from("\r\n\r\n"));
        const tailIdx = rawBody.lastIndexOf(Buffer.from("\r\n--"));
        const payload =
          hdrEnd >= 0 && tailIdx > hdrEnd + 4
            ? new Uint8Array(rawBody.subarray(hdrEnd + 4, tailIdx))
            : new Uint8Array(rawBody);
        const cid = await computeIpfsCidV0(payload);
        pinnedBlobs.set(cid, payload);
        pinnedSet.add(cid);
        addCalls += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Name: "blob", Hash: cid, Size: String(payload.byteLength) }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/pin/ls") {
        const keys = {};
        for (const c of pinnedSet) keys[c] = { Type: "recursive" };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Keys: keys }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/pin/rm") {
        const cid = url.searchParams.get("arg") || "";
        if (!pinnedSet.has(cid)) {
          res.writeHead(500, { "Content-Type": "text/plain" });
          res.end("not pinned");
          return;
        }
        pinnedSet.delete(cid);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Pins: [cid] }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/cat") {
        const cid = url.searchParams.get("arg") || "";
        const b = pinnedBlobs.get(cid);
        if (!b || !pinnedSet.has(cid)) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.from(b));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => localKubo.listen(0, "127.0.0.1", r));
    const kuboUrl = `http://127.0.0.1:${localKubo.address().port}`;
    const prevKuboRpc = process.env.KUBO_RPC;
    const prevIpfsRpc = process.env.IPFS_RPC;
    setPinataJwt("");
    setKuboGatewayEndpoint("");
    setKuboRpcEndpoint(kuboUrl);
    process.env.KUBO_RPC = kuboUrl;
    delete process.env.IPFS_RPC;

    try {
      const sharedCid = await computeIpfsCidV0(new TextEncoder().encode("IPFS06_LOCAL_SHARED_CID_PAYLOAD"));
      pinnedSet.add(sharedCid);
      const t0 = 1_750_000_000_000;

      // Scenario A: Two concurrent sessions share the SAME CID; cancelling session #2 MUST NOT allow GC to unpin session #1!
      await recordMintSessionUploadReceipt({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboOrigin: kuboUrl,
        mintSessionId: "sess_shared_1",
        cids: [sharedCid],
        stage: "uploaded",
        holdSec: 600,
        maxCommitHoldSec: 1200,
        nowMs: t0,
      });
      await recordMintSessionUploadReceipt({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboOrigin: kuboUrl,
        mintSessionId: "sess_shared_2",
        cids: [sharedCid],
        stage: "uploaded",
        holdSec: 600,
        maxCommitHoldSec: 1200,
        nowMs: t0,
      });
      await clearMintSessionUploadReceipt({ account: donor1.address, mintSessionId: "sess_shared_2", cids: [sharedCid] });
      expect(hasActiveLocalMintSessionForMultihash(sharedCid, t0 + 10_000)).to.equal(true);
      const gcWhileSess1Active = await gcUnreferencedOrphanPins({
        account: donor1.address,
        registry,
        kuboRpc: kuboUrl,
        candidateCids: [sharedCid],
        nowMs: t0 + 10_000,
      });
      expect(gcWhileSess1Active.removed).to.deep.equal([]);
      expect(gcWhileSess1Active.skippedActiveSession).to.include(sharedCid);
      expect(pinnedSet.has(sharedCid)).to.equal(true);

      // Scenario B: Commit without reveal holds pin within finite maxCommitHoldSec, and GC removes it cleanly after expiry!
      await recordMintSessionUploadReceipt({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboOrigin: kuboUrl,
        mintSessionId: "sess_shared_1",
        cids: [sharedCid],
        stage: "committed",
        holdSec: 600,
        maxCommitHoldSec: 1200,
        nowMs: t0 + 900_000,
      });
      // Still protected before createdAt + maxCommitHoldSec (t0 + 1,200,000)
      const gcBeforeExpiry = await gcUnreferencedOrphanPins({
        account: donor1.address,
        registry,
        kuboRpc: kuboUrl,
        candidateCids: [sharedCid],
        nowMs: t0 + 1_100_000,
      });
      expect(gcBeforeExpiry.removed).to.deep.equal([]);
      // After finite maxCommitHoldSec expires, GC cleanly unpins!
      const gcAfterExpiry = await gcUnreferencedOrphanPins({
        account: donor1.address,
        registry,
        kuboRpc: kuboUrl,
        candidateCids: [sharedCid],
        nowMs: t0 + 1_201_000,
      });
      expect(gcAfterExpiry.removed).to.include(sharedCid);
      expect(pinnedSet.has(sharedCid)).to.equal(false);

      // Scenario D (BOTH race directions): Concurrent Resume <-> GC under withMultihashPinMutex!
      // D1: Resume acquires mutex first (pauses in preExtendHook while GC queues on SAME multihash) -> Resume extends hold, GC sees active hold and MUST NOT unpin!
      const raceCid1 = await computeIpfsCidV0(new TextEncoder().encode("IPFS06_LOCAL_RACE_D1"));
      pinnedSet.add(raceCid1);
      await recordMintSessionUploadReceipt({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboOrigin: kuboUrl,
        mintSessionId: "sess_race_d1",
        cids: [raceCid1],
        stage: "committed",
        holdSec: 300,
        maxCommitHoldSec: 3600,
        nowMs: t0,
      });
      const boundaryTime = t0 + 301_000; // Right past initial 300s hold, within 3600s maxCommitHoldSec!
      let gcStartedPromise = null;
      const resumeD1 = await checkAndHoldLocalKuboMintSessionPins({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboRpc: kuboUrl,
        mintSessionId: "sess_race_d1",
        cids: [raceCid1],
        holdSec: 600,
        maxCommitHoldSec: 3600,
        nowMs: boundaryTime,
        preExtendHook: async () => {
          // Launch GC concurrently while Resume holds the per-multihash mutex!
          gcStartedPromise = gcUnreferencedOrphanPins({
            account: donor1.address,
            registry,
            kuboRpc: kuboUrl,
            candidateCids: [raceCid1],
            nowMs: boundaryTime,
          });
          await new Promise((r) => setTimeout(r, 40));
        },
      });
      const gcD1 = await gcStartedPromise;
      expect(resumeD1.pinsAlive).to.equal(true);
      expect(gcD1.removed).to.deep.equal([]);
      expect(gcD1.skippedActiveSession).to.include(raceCid1);
      expect(pinnedSet.has(raceCid1)).to.equal(true);

      // D2: GC acquires mutex first (pauses in preUnpinHook while Resume queues on SAME multihash) -> GC unpins first, Resume receives pinsAlive === false!
      const raceCid2 = await computeIpfsCidV0(new TextEncoder().encode("IPFS06_LOCAL_RACE_D2"));
      pinnedSet.add(raceCid2);
      await recordMintSessionUploadReceipt({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboOrigin: kuboUrl,
        mintSessionId: "sess_race_d2",
        cids: [raceCid2],
        stage: "committed",
        holdSec: 300,
        maxCommitHoldSec: 3600,
        nowMs: t0,
      });
      let resumeD2Promise = null;
      const gcD2 = await gcUnreferencedOrphanPins({
        account: donor1.address,
        registry,
        kuboRpc: kuboUrl,
        candidateCids: [raceCid2],
        nowMs: boundaryTime,
        preUnpinHook: async () => {
          resumeD2Promise = checkAndHoldLocalKuboMintSessionPins({
            account: donor1.address,
            chainId: 31337,
            registryAddress: registry.target,
            kuboRpc: kuboUrl,
            mintSessionId: "sess_race_d2",
            cids: [raceCid2],
            holdSec: 600,
            maxCommitHoldSec: 3600,
            nowMs: boundaryTime,
          });
          await new Promise((r) => setTimeout(r, 40));
        },
      });
      const resumeD2 = await resumeD2Promise;
      expect(gcD2.removed).to.include(raceCid2);
      expect(pinnedSet.has(raceCid2)).to.equal(false);
      expect(resumeD2.pinsAlive).to.equal(false);
      expect(resumeD2.missingCids).to.include(raceCid2);

      // D3: On-chain reveal completes WHILE GC is waiting on withMultihashPinMutex -> GC MUST refresh registry.dataCount() inside mutex and NEVER unpin the newly anchored CID!
      const raceCid3 = await computeIpfsCidV0(new TextEncoder().encode("IPFS06_LOCAL_RACE_D3_ANCHORED"));
      pinnedSet.add(raceCid3);
      await recordMintSessionUploadReceipt({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboOrigin: kuboUrl,
        mintSessionId: "sess_race_d3",
        cids: [raceCid3],
        stage: "committed",
        holdSec: 60,
        maxCommitHoldSec: 120,
        nowMs: t0,
      });
      const dynItems = [];
      const dynRegistry = {
        async dataCount() { return dynItems.length; },
        async getGenomicData(id) { return dynItems[id - 1]; },
      };
      let gcD3Promise = null;
      await withMultihashPinMutex([raceCid3], async () => {
        gcD3Promise = gcUnreferencedOrphanPins({
          account: donor1.address,
          registry: dynRegistry,
          kuboRpc: kuboUrl,
          candidateCids: [raceCid3],
          nowMs: t0 + 61_000,
        });
        await new Promise((r) => setTimeout(r, 30));
        // Dataset mint confirms on-chain while GC is queued on the mutex
        dynItems.push({ rawCiphertextCid: raceCid3, summaryCiphertextCid: "", metadataCid: "" });
      });
      const gcD3 = await gcD3Promise;
      expect(gcD3.removed).to.deep.equal([]);
      expect(gcD3.skippedReferenced).to.include(raceCid3);
      expect(pinnedSet.has(raceCid3)).to.equal(true);

      // Scenario C: Commit-reveal resume after GC unpinned one of the 3 CIDs -> MUST NOT reveal dead CID, clears stale sessionStorage, re-pins 3 fresh CIDs & mints!
      const RegF2 = await ethers.getContractFactory("GenomicsRegistry");
      const crRegistry = await RegF2.deploy(token.target, nft.target, owner.address);
      await crRegistry.waitForDeployment();
      const NftF2 = await ethers.getContractFactory("GenomicNFT");
      const crNft = await NftF2.deploy(owner.address, 1000);
      await crNft.waitForDeployment();
      const crReg2 = await RegF2.deploy(token.target, crNft.target, owner.address);
      await crReg2.waitForDeployment();
      await (await crNft.connect(owner).setRegistryContract(crReg2.target)).wait();
      await (await crReg2.connect(owner).setCommitRevealRequired(true)).wait();

      clearVaultMemoryCache();
      const donorKp = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(donor1.address, donorKp);
      await (await crReg2.connect(donor1).registerResearcherPublicKey(await exportPublicKey(donorKp.publicKey))).wait();

      const memSession = new Map();
      const fakeSessionStore = {
        getItem: (k) => (memSession.has(k) ? memSession.get(k) : null),
        setItem: (k, v) => memSession.set(k, String(v)),
        removeItem: (k) => memSession.delete(k),
      };

      const revealSel = crReg2.interface.getFunction("revealAndRegisterGenomicDataBundle").selector.toLowerCase();
      let failRevealOnce = true;
      const revealedTxArgs = [];
      const origSend = donor1.sendTransaction.bind(donor1);
      const proxiedDonor = new Proxy(donor1, {
        get(target, prop, receiver) {
          if (prop === "sendTransaction") {
            return async (txReq) => {
              const dataHex = String(txReq?.data || "").toLowerCase();
              if (dataHex.startsWith(revealSel)) {
                if (failRevealOnce) {
                  failRevealOnce = false;
                  throw new Error("Simulated reveal interruption before GC");
                }
                revealedTxArgs.push(crReg2.interface.parseTransaction({ data: txReq.data }).args);
              }
              return origSend(txReq);
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      const sampleVcf = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";
      const basePublishArgs = {
        rawFileText: sampleVcf,
        subjectId: "DONOR_IPFS06_SCENARIO_C",
        disease: "ALDH2 Metabolism Study",
        geneSymbol: "ALDH2",
        hpoCode: "HP:0001939",
        ancestryRegion: "Vietnamese Kinh",
        fileFormat: "VCF v4.2",
        priceGeno: "50",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor1.address,
        signer: proxiedDonor,
        registryAddress: crReg2.target,
        sessionStore: fakeSessionStore,
      };

      let threwFirst = false;
      try {
        await publishGenomicDataset(basePublishArgs);
      } catch (e) {
        threwFirst = /Simulated reveal interruption/i.test(e.message);
      }
      expect(threwFirst).to.equal(true);
      expect(memSession.size).to.equal(1);
      const savedCommitObj = JSON.parse(Array.from(memSession.values())[0]);
      const deadRawCid = savedCommitObj.rawCid;
      expect(pinnedSet.has(deadRawCid)).to.equal(true);

      // Simulate Orphan GC unpinning the rawCid before user retries!
      pinnedSet.delete(deadRawCid);
      const addCallsBeforeRetry = addCalls;

      // Attempt #2 MUST detect deadRawCid is gone, NOT reveal deadRawCid, clear stale sessionStorage, and upload 3 fresh CIDs!
      const retryRes = await publishGenomicDataset(basePublishArgs);
      expect(retryRes.resumed).to.not.equal(true);
      expect(retryRes.rawCid).to.not.equal(deadRawCid);
      expect(addCalls).to.equal(addCallsBeforeRetry + 3);
      expect(pinnedSet.has(retryRes.rawCid)).to.equal(true);
      expect(pinnedSet.has(retryRes.summaryCid)).to.equal(true);
      expect(pinnedSet.has(retryRes.metadataCid)).to.equal(true);
      expect(revealedTxArgs).to.have.lengthOf(1);
      expect(revealedTxArgs[0][2][0]).to.equal(retryRes.rawCid);
      expect(memSession.size).to.equal(0);
    } finally {
      clearStagedOrphanUpload(donor1.address);
      for (const sid of ["sess_shared_1", "sess_shared_2", "sess_race_d1", "sess_race_d2", "sess_race_d3"]) {
        await clearMintSessionUploadReceipt({ account: donor1.address, mintSessionId: sid }).catch(() => {});
      }
      if (prevKuboRpc === undefined) delete process.env.KUBO_RPC;
      else process.env.KUBO_RPC = prevKuboRpc;
      if (prevIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpc;
      setKuboRpcEndpoint("http://127.0.0.1:5001");
      setKuboGatewayEndpoint("http://127.0.0.1:8080");
      await new Promise((r) => localKubo.close(r));
    }
  });

  it("Low #3: checkAndHoldLocalKuboMintSessionPins & gcUnreferencedOrphanPins re-hydrate concurrent cross-tab localStorage receipts before persisting", async function () {
    const [, donor] = await ethers.getSigners();
    const cidA = await computeIpfsCidV0(new TextEncoder().encode("LOW3_TAB_A_ALIVE_CID"));
    const cidMissing = await computeIpfsCidV0(new TextEncoder().encode("LOW3_TAB_A_MISSING_CID"));
    const cidOtherTab = await computeIpfsCidV0(new TextEncoder().encode("LOW3_TAB_B_UNRELATED_CID"));
    const cidGc = await computeIpfsCidV0(new TextEncoder().encode("LOW3_TAB_A_GC_CID"));
    const cidOtherTab2 = await computeIpfsCidV0(new TextEncoder().encode("LOW3_TAB_B_UNRELATED_CID_2"));

    const lsMap = new Map();
    const fakeLs = {
      getItem: (k) => (lsMap.has(k) ? lsMap.get(k) : null),
      setItem: (k, v) => lsMap.set(k, String(v)),
      removeItem: (k) => lsMap.delete(k),
    };
    const prevWindow = globalThis.window;
    globalThis.window = { ...(prevWindow || {}), localStorage: fakeLs };

    const pinned = new Set([cidA, cidGc]);
    let injectDuringPinLs = null;
    let injectDuringPinRm = null;
    const stubKubo = http.createServer((req, res) => {
      const u = new URL(req.url, "http://127.0.0.1");
      if (req.method === "POST" && u.pathname === "/api/v0/pin/ls") {
        if (typeof injectDuringPinLs === "function") {
          const fn = injectDuringPinLs;
          injectDuringPinLs = null;
          fn();
        }
        const Keys = {};
        for (const c of pinned) Keys[c] = { Type: "recursive" };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Keys }));
        return;
      }
      if (req.method === "POST" && u.pathname === "/api/v0/pin/rm") {
        const arg = u.searchParams.get("arg") || "";
        if (typeof injectDuringPinRm === "function") {
          const fn = injectDuringPinRm;
          injectDuringPinRm = null;
          fn();
        }
        pinned.delete(arg);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Pins: [arg] }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => stubKubo.listen(0, "127.0.0.1", r));
    const kuboUrl = `http://127.0.0.1:${stubKubo.address().port}`;
    const regAddr = "0x5555555555555555555555555555555555555555";
    const t0 = 1_760_000_000_000;

    try {
      await recordMintSessionUploadReceipt({
        account: donor.address,
        chainId: 31337,
        registryAddress: regAddr,
        kuboOrigin: kuboUrl,
        mintSessionId: "tabA_sess",
        cids: [cidA, cidMissing, cidGc],
        stage: "uploaded",
        holdSec: 300,
        maxCommitHoldSec: 3600,
        nowMs: t0,
      });

      const writeOtherTabReceipt = (otherSess, otherCid) => {
        const cur = JSON.parse(fakeLs.getItem("GENOCHAIN_VAULT_UPLOAD_RECEIPTS_V1") || "{}");
        const k = `31337:${regAddr}:${kuboUrl}:${donor.address.toLowerCase()}:${otherSess}:${otherCid}`;
        cur[k] = {
          key: k,
          chainId: "31337",
          registryAddress: regAddr,
          kuboOrigin: kuboUrl,
          account: donor.address.toLowerCase(),
          mintSessionId: otherSess,
          cid: otherCid,
          multihash: otherCid,
          stage: "uploaded",
          commitHash: "",
          createdAt: t0 + 1000,
          updatedAt: t0 + 1000,
          holdUntil: t0 + 600_000,
        };
        fakeLs.setItem("GENOCHAIN_VAULT_UPLOAD_RECEIPTS_V1", JSON.stringify(cur));
      };

      // Case 1: Tab B writes cidOtherTab DURING Tab A's /api/v0/pin/ls (alive path) -> cidOtherTab MUST survive!
      injectDuringPinLs = () => writeOtherTabReceipt("tabB_sess", cidOtherTab);
      const resAlive = await checkAndHoldLocalKuboMintSessionPins({
        account: donor.address,
        chainId: 31337,
        registryAddress: regAddr,
        kuboRpc: kuboUrl,
        mintSessionId: "tabA_sess",
        cids: [cidA],
        holdSec: 600,
        maxCommitHoldSec: 3600,
        nowMs: t0 + 5000,
      });
      expect(resAlive.pinsAlive).to.equal(true);
      const stored1 = JSON.parse(fakeLs.getItem("GENOCHAIN_VAULT_UPLOAD_RECEIPTS_V1"));
      expect(Object.values(stored1).some((r) => r.cid === cidOtherTab)).to.equal(true);
      expect(Object.values(stored1).some((r) => r.cid === cidA && r.stage === "committed")).to.equal(true);

      // Case 2: Tab B writes cidOtherTab2 DURING Tab A's /api/v0/pin/ls (missing CID delete path) -> cidOtherTab2 MUST survive!
      injectDuringPinLs = () => writeOtherTabReceipt("tabB_sess2", cidOtherTab2);
      const resMiss = await checkAndHoldLocalKuboMintSessionPins({
        account: donor.address,
        chainId: 31337,
        registryAddress: regAddr,
        kuboRpc: kuboUrl,
        mintSessionId: "tabA_sess",
        cids: [cidMissing],
        holdSec: 600,
        maxCommitHoldSec: 3600,
        nowMs: t0 + 6000,
      });
      expect(resMiss.pinsAlive).to.equal(false);
      const stored2 = JSON.parse(fakeLs.getItem("GENOCHAIN_VAULT_UPLOAD_RECEIPTS_V1"));
      expect(Object.values(stored2).some((r) => r.cid === cidOtherTab)).to.equal(true);
      expect(Object.values(stored2).some((r) => r.cid === cidOtherTab2)).to.equal(true);
      expect(Object.values(stored2).some((r) => r.cid === cidMissing)).to.equal(false);

      // Case 3: Sibling check — Tab B writes another CID DURING gcUnreferencedOrphanPins /api/v0/pin/rm -> MUST survive!
      const cidOtherTab3 = await computeIpfsCidV0(new TextEncoder().encode("LOW3_TAB_B_DURING_GC_CID"));
      injectDuringPinRm = () => writeOtherTabReceipt("tabB_sess3", cidOtherTab3);
      const emptyReg = { async dataCount() { return 0; }, async getGenomicData() { return null; } };
      const gcRes = await gcUnreferencedOrphanPins({
        account: donor.address,
        registry: emptyReg,
        kuboRpc: kuboUrl,
        candidateCids: [cidGc],
        nowMs: t0 + 400_000,
      });
      expect(gcRes.removed).to.include(cidGc);
      const stored3 = JSON.parse(fakeLs.getItem("GENOCHAIN_VAULT_UPLOAD_RECEIPTS_V1"));
      expect(Object.values(stored3).some((r) => r.cid === cidOtherTab3)).to.equal(true);

      // Case 4: Real browser invocation with nowMs omitted (null) MUST use Date.now(), NOT Number(null) === 0 (1970 epoch), and deduplicate duplicate CIDs!
      const cidRealClock = await computeIpfsCidV0(new TextEncoder().encode("LOW3_REAL_CLOCK_NOWMS_NULL"));
      pinned.add(cidRealClock);
      const beforeNow = Date.now();
      const recReal = await recordMintSessionUploadReceipt({
        account: donor.address,
        chainId: 31337,
        registryAddress: regAddr,
        kuboOrigin: kuboUrl,
        mintSessionId: "real_clock_sess",
        cids: [cidRealClock, cidRealClock],
        stage: "uploaded",
        holdSec: 120,
        maxCommitHoldSec: 3600,
      });
      expect(recReal.recorded).to.equal(1);
      expect(recReal.holdUntil).to.be.at.least(beforeNow + 119_000);
      expect(hasActiveLocalMintSessionForMultihash(cidRealClock)).to.equal(true);
      expect(hasActiveLocalMintSessionForMultihash(cidRealClock, Date.now())).to.equal(true);
      expect(hasActiveLocalMintSessionForMultihash(cidRealClock, Date.now() + 200_000)).to.equal(false);

      const holdReal = await checkAndHoldLocalKuboMintSessionPins({
        account: donor.address,
        chainId: 31337,
        registryAddress: regAddr,
        kuboRpc: kuboUrl,
        mintSessionId: "real_clock_sess",
        cids: [cidRealClock, cidRealClock],
        holdSec: 180,
        maxCommitHoldSec: 3600,
      });
      expect(holdReal.pinsAlive).to.equal(true);
      expect(holdReal.holdUntil).to.be.at.least(beforeNow + 179_000);
      await clearMintSessionUploadReceipt({ account: donor.address, mintSessionId: "real_clock_sess" });
    } finally {
      if (prevWindow === undefined) delete globalThis.window;
      else globalThis.window = prevWindow;
      clearStagedOrphanUpload(donor.address);
      await new Promise((r) => stubKubo.close(r));
    }
  });

  it("IPFS-06 (Plan v7 CAS & Short-Circuit): withInflightMintTxLock releases before waitForTransaction, CAS prevents cross-tab clobber, rx.status===0 short-circuits Step1/2/3, and confirmed reconcile skips duplicate mint", async function () {
    const lsMap = new Map();
    const fakePersistStore = {
      getItem: (k) => (lsMap.has(k) ? lsMap.get(k) : null),
      setItem: (k, v) => lsMap.set(k, String(v)),
      removeItem: (k) => lsMap.delete(k),
    };
    // 0. buildInflightMintScopeKey MUST exclude plaintextFingerprint (0 plaintext fingerprint in localStorage!)
    const scopeKey = buildInflightMintScopeKey({
      chainId: 31337,
      registryAddress: registry.target,
      account: donor1.address,
      plaintextFingerprint: "0x" + "ab".repeat(32),
    });
    expect(scopeKey).to.equal(`31337:${registry.target.toLowerCase()}:${donor1.address.toLowerCase()}`);
    expect(scopeKey).to.not.include("abab");

    // 1. CAS conflict: Tab A waits on waitForTransaction (lock MUST be released!) while Tab B replaces record with txHashB.
    const txHashA = "0x" + "aa".repeat(32);
    const txHashB = "0x" + "bb".repeat(32);
    writeInflightMintTxRecord(fakePersistStore, scopeKey, {
      mintSessionId: "sess_tab_a",
      registerTxHash: txHashA,
      status: "pending",
    });
    let tabBAcquiredWhileWaiting = false;
    const casProvider = {
      getTransactionReceipt: async () => null,
      waitForTransaction: async () => {
        await withInflightMintTxLock(scopeKey, async () => {
          tabBAcquiredWhileWaiting = true;
          writeInflightMintTxRecord(fakePersistStore, scopeKey, {
            mintSessionId: "sess_tab_b",
            registerTxHash: txHashB,
            status: "pending",
          });
        });
        return { status: 1, hash: txHashA };
      },
      getTransaction: async () => null,
    };
    const casRes = await reconcileInflightMintTx({
      provider: casProvider,
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 500,
    });
    expect(tabBAcquiredWhileWaiting).to.equal(true);
    expect(casRes.status).to.equal("superseded");
    expect(casRes.sameTx).to.equal(false);
    // Tab B's newer txHashB record MUST remain intact!
    const afterCas = readInflightMintTxRecord(fakePersistStore, scopeKey);
    expect(afterCas?.registerTxHash).to.equal(txHashB);
    expect(afterCas?.mintSessionId).to.equal("sess_tab_b");

    // 2. rx.status === 0 short-circuit in Step 1 (no waitForTransaction, no getTransaction)
    let step2Calls = 0;
    let step3Calls = 0;
    writeInflightMintTxRecord(fakePersistStore, scopeKey, {
      mintSessionId: "sess_rev_1",
      registerTxHash: txHashA,
      status: "pending",
    });
    const revStep1 = await reconcileInflightMintTx({
      provider: {
        getTransactionReceipt: async () => ({ status: 0, hash: txHashA }),
        waitForTransaction: async () => {
          step2Calls += 1;
          return null;
        },
        getTransaction: async () => {
          step3Calls += 1;
          return null;
        },
      },
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 200,
    });
    expect(revStep1.status).to.equal("reverted");
    expect(step2Calls).to.equal(0);
    expect(step3Calls).to.equal(0);
    expect(readInflightMintTxRecord(fakePersistStore, scopeKey)).to.equal(null);

    // 3. rx.status === 0 short-circuit in Step 2 (waitForTransaction returns status 0 or throws CALL_EXCEPTION with receipt) -> 0 getTransaction calls
    step3Calls = 0;
    writeInflightMintTxRecord(fakePersistStore, scopeKey, {
      mintSessionId: "sess_rev_2",
      registerTxHash: txHashA,
      status: "pending",
    });
    const revStep2 = await reconcileInflightMintTx({
      provider: {
        getTransactionReceipt: async () => null,
        waitForTransaction: async () => {
          const err = new Error("execution reverted");
          err.receipt = { status: 0, hash: txHashA };
          throw err;
        },
        getTransaction: async () => {
          step3Calls += 1;
          return { hash: txHashA };
        },
      },
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 200,
    });
    expect(revStep2.status).to.equal("reverted");
    expect(step3Calls).to.equal(0);
    expect(readInflightMintTxRecord(fakePersistStore, scopeKey)).to.equal(null);

    // 4. rxRetry.status === 0 in Step 3 after waitForTransaction timeout -> clears inFlight & returns reverted
    let receiptCallIdx = 0;
    writeInflightMintTxRecord(fakePersistStore, scopeKey, {
      mintSessionId: "sess_rev_3",
      registerTxHash: txHashA,
      status: "pending",
    });
    const revStep3 = await reconcileInflightMintTx({
      provider: {
        getTransactionReceipt: async () => {
          receiptCallIdx += 1;
          // Call 1 (Step 1) -> null; Call 2 (wait timeout fallback) -> null; Call 3 (Step 3 rxRetry) -> status 0
          return receiptCallIdx >= 3 ? { status: 0, hash: txHashA } : null;
        },
        waitForTransaction: async () => {
          await new Promise((r) => setTimeout(r, 150));
          return null;
        },
        getTransaction: async () => ({ hash: txHashA }),
      },
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 80,
    });
    expect(revStep3.status).to.equal("reverted");
    expect(readInflightMintTxRecord(fakePersistStore, scopeKey)).to.equal(null);

    // 5. Pending mempool tx keeps record intact; null getTransaction + null receipt with latestNonce <= txNonce ALSO stays "pending" (NEVER drops!)
    writeInflightMintTxRecord(fakePersistStore, scopeKey, {
      mintSessionId: "sess_pend",
      registerTxHash: txHashA,
      account: donor1.address,
      registryAddress: registry.target,
      txNonce: 4,
      txBlockFloor: 10,
      status: "pending",
    });
    const pendRes = await reconcileInflightMintTx({
      provider: {
        getTransactionReceipt: async () => null,
        waitForTransaction: async () => null,
        getTransaction: async () => ({ hash: txHashA }),
      },
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 60,
    });
    expect(pendRes.status).to.equal("pending");
    expect(readInflightMintTxRecord(fakePersistStore, scopeKey)?.registerTxHash).to.equal(txHashA);

    const nullNoNonceAdvanceRes = await reconcileInflightMintTx({
      provider: {
        getTransactionReceipt: async () => null,
        waitForTransaction: async () => null,
        getTransaction: async () => null,
        getBlockNumber: async () => 15,
        getTransactionCount: async () => 4, // latestNonce === txNonce (still not mined!)
      },
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 60,
    });
    expect(nullNoNonceAdvanceRes.status).to.equal("pending");
    expect(readInflightMintTxRecord(fakePersistStore, scopeKey)?.registerTxHash).to.equal(txHashA);

    // 5b. Nonce/RBF reconciliation: latestNonce > txNonce + matching GenomicDataRegistered on targetRegistry with tx.nonce === txNonce -> confirmed (replacedByRbf)
    const rbfCidA = await computeIpfsCidV0(new TextEncoder().encode("RBF_RAW"));
    const rbfCidB = await computeIpfsCidV0(new TextEncoder().encode("RBF_SUM"));
    const rbfCidC = await computeIpfsCidV0(new TextEncoder().encode("RBF_META"));
    const rbfRawHash = "0x" + "55".repeat(32);
    const rbfHashB = "0x" + "cc".repeat(32);
    writeInflightMintTxRecord(fakePersistStore, scopeKey, {
      mintSessionId: "sess_rbf_ok",
      registerTxHash: txHashA,
      account: donor1.address,
      registryAddress: registry.target,
      txNonce: 4,
      txBlockFloor: 10,
      rawDataHash: rbfRawHash,
      rawCid: rbfCidA,
      summaryCid: rbfCidB,
      metadataCid: rbfCidC,
      status: "pending",
    });
    const rbfRegLog = {
      ...registry.interface.encodeEventLog("GenomicDataRegistered", [
        88n,
        88n,
        donor1.address,
        rbfRawHash,
        ethers.parseEther("10"),
        rbfCidC,
      ]),
      address: registry.target,
      transactionHash: txHashB,
      blockNumber: 12,
      index: 0,
      args: { dataId: 88n },
    };
    const rbfMockReg = {
      target: registry.target,
      filters: { GenomicDataRegistered: () => ({}) },
      queryFilter: async () => [rbfRegLog],
      getGenomicData: async (id) =>
        Number(id) === 88
          ? {
              rawDataHash: rbfRawHash,
              rawCiphertextCid: rbfCidA,
              summaryCiphertextCid: rbfCidB,
              metadataCid: rbfCidC,
            }
          : null,
    };
    const rbfConfirmedRes = await reconcileInflightMintTx({
      provider: {
        getTransactionReceipt: async (h) => (h === txHashB ? { status: 1, hash: txHashB, logs: [rbfRegLog] } : null),
        waitForTransaction: async () => null,
        getTransaction: async (h) => (h === txHashB ? { hash: txHashB, from: donor1.address, nonce: 4 } : null),
        getBlockNumber: async () => 15,
        getTransactionCount: async () => 5, // latestNonce > txNonce (4)
      },
      registryContract: rbfMockReg,
      targetRegistryAddress: registry.target,
      account: donor1.address,
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 60,
    });
    expect(rbfConfirmedRes.status).to.equal("confirmed");
    expect(rbfConfirmedRes.replacedByRbf).to.equal(true);
    expect(rbfConfirmedRes.dataId).to.equal(88);
    expect(readInflightMintTxRecord(fakePersistStore, scopeKey)).to.equal(null);

    // 5c. Nonce consumed by an unrelated non-mint tx with same txNonce in finite window -> clears cleanly as nonce_replaced_other
    writeInflightMintTxRecord(fakePersistStore, scopeKey, {
      mintSessionId: "sess_nonce_other",
      registerTxHash: txHashA,
      account: donor1.address,
      registryAddress: registry.target,
      txNonce: 4,
      txBlockFloor: 10,
      status: "pending",
    });
    const otherNonceRes = await reconcileInflightMintTx({
      provider: {
        getTransactionReceipt: async () => null,
        waitForTransaction: async () => null,
        getTransaction: async () => null,
        getBlockNumber: async () => 12,
        getTransactionCount: async () => 5,
        getBlock: async (bn) =>
          bn === 11
            ? { prefetchedTransactions: [{ hash: txHashB, from: donor1.address, nonce: 4 }] }
            : { prefetchedTransactions: [] },
      },
      registryContract: {
        target: registry.target,
        filters: { GenomicDataRegistered: () => ({}) },
        queryFilter: async () => [],
      },
      targetRegistryAddress: registry.target,
      account: donor1.address,
      persistStore: fakePersistStore,
      scopeKey,
      pendingWaitTimeoutMs: 60,
    });
    expect(otherNonceRes.status).to.equal("nonce_replaced_other");
    expect(readInflightMintTxRecord(fakePersistStore, scopeKey)).to.equal(null);

    // 6. publishGenomicDataset reconciles a pre-confirmed GENO_INFLIGHT_MINT_TX_V1 tx with 0 uploads and 0 new txs!
    const vcfText = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";
    const cidA = await computeIpfsCidV0(new TextEncoder().encode("RECONCILE_RAW"));
    const cidB = await computeIpfsCidV0(new TextEncoder().encode("RECONCILE_SUM"));
    const cidC = await computeIpfsCidV0(new TextEncoder().encode("RECONCILE_META"));
    const pinStub = http.createServer((req, res) => {
      if (req.url?.startsWith("/api/v0/pin/ls")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Keys: { [cidA]: { Type: "recursive" }, [cidB]: { Type: "recursive" }, [cidC]: { Type: "recursive" } } }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => pinStub.listen(0, "127.0.0.1", r));
    const pinRpc = `http://127.0.0.1:${pinStub.address().port}`;
    const prevKuboRpcReconcile = process.env.KUBO_RPC;
    const prevIpfsRpcReconcile = process.env.IPFS_RPC;
    const prevKuboGwReconcile = process.env.KUBO_GATEWAY;
    const prevIpfsGwReconcile = process.env.IPFS_GATEWAY;
    process.env.KUBO_RPC = pinRpc;
    delete process.env.IPFS_RPC;
    delete process.env.KUBO_GATEWAY;
    delete process.env.IPFS_GATEWAY;
    setKuboGatewayEndpoint("");
    setKuboRpcEndpoint(pinRpc);
    clearVaultMemoryCache();
    const kp = await generateAsymmetricKeyPair(false);
    await savePersistentKeyPair(donor1.address, kp);
    try {
      const regLog = registry.interface.encodeEventLog(
        "GenomicDataRegistered",
        [77n, 77n, donor1.address, "0x" + "11".repeat(32), ethers.parseEther("25"), cidC]
      );
      const fp = await computePlaintextFingerprint(null, vcfText);
      const realScope = buildInflightMintScopeKey({
        chainId: 31337,
        registryAddress: registry.target,
        account: donor1.address,
        plaintextFingerprint: fp,
      });
      writeInflightMintTxRecord(fakePersistStore, realScope, {
        mintSessionId: "ms_reconcile_done",
        registerTxHash: txHashB,
        rawDataHash: "0x" + "11".repeat(32),
        summaryHash: "0x" + "22".repeat(32),
        metadataHash: "0x" + "33".repeat(32),
        rawCid: cidA,
        summaryCid: cidB,
        metadataCid: cidC,
        blindTagsCount: 4,
      });
      let sentNewTx = 0;
      const mockSigner = {
        provider: {
          getNetwork: async () => ({ chainId: 31337n }),
          getTransactionReceipt: async (h) => (h === txHashB ? { status: 1, hash: txHashB, logs: [regLog] } : null),
          call: async () => "0x" + "00".repeat(32),
        },
        sendTransaction: async () => {
          sentNewTx += 1;
          throw new Error("Should NOT broadcast a new tx when GENO_INFLIGHT_MINT_TX_V1 is already confirmed");
        },
      };
      const reconciledPub = await publishGenomicDataset({
        rawFileText: vcfText,
        subjectId: "DONOR_RECONCILE_OK",
        disease: "ALDH2 Trait",
        geneSymbol: "ALDH2",
        hpoCode: "HP:0001939",
        ancestryRegion: "East Asian",
        priceGeno: "25",
        durationDays: "30",
        account: donor1.address,
        signer: mockSigner,
        registryAddress: registry.target,
        persistStore: fakePersistStore,
      });
      expect(sentNewTx).to.equal(0);
      expect(reconciledPub.resumed).to.equal(true);
      expect(reconciledPub.dataId).to.equal(77);
      expect(reconciledPub.ipfsAvailable).to.equal(true);
      expect(reconciledPub.ipfsStatus).to.equal("available");
      expect(readInflightMintTxRecord(fakePersistStore, realScope)).to.equal(null);

      // 7. retrieveFromIpfs & fetchFromKuboGateway cleanly honor options.signal abort (#12 compatibility)
      const ac = new AbortController();
      ac.abort(new Error("aborted_by_caller"));
      let sigAborted = false;
      try {
        await retrieveFromIpfs(cidA, undefined, { bypassCache: true, signal: ac.signal });
      } catch (err) {
        sigAborted = err?.message === "aborted_by_caller" || err?.name === "AbortError";
      }
      expect(sigAborted).to.equal(true);
    } finally {
      if (prevKuboRpcReconcile === undefined) delete process.env.KUBO_RPC;
      else process.env.KUBO_RPC = prevKuboRpcReconcile;
      if (prevIpfsRpcReconcile === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpcReconcile;
      if (prevKuboGwReconcile === undefined) delete process.env.KUBO_GATEWAY;
      else process.env.KUBO_GATEWAY = prevKuboGwReconcile;
      if (prevIpfsGwReconcile === undefined) delete process.env.IPFS_GATEWAY;
      else process.env.IPFS_GATEWAY = prevIpfsGwReconcile;
      await new Promise((r) => pinStub.close(r));
    }
  });

  it("IPFS-06 (Plan v7 Read-Only Pin Check & Strict tokenURI GC): expired hold returns available read-only, 429/502/timeout/SIWE-reject return unverified, and tokenURI non-revert or mismatched tokenId fails closed", async function () {
    const cid1 = await computeIpfsCidV0(new TextEncoder().encode("READONLY_PIN_1"));
    const cid2 = await computeIpfsCidV0(new TextEncoder().encode("READONLY_PIN_2"));
    const cid3 = await computeIpfsCidV0(new TextEncoder().encode("READONLY_PIN_3"));

    let kuboMode = "all_present";
    const kuboRo = http.createServer((req, res) => {
      if (req.url?.startsWith("/api/v0/pin/ls")) {
        if (kuboMode === "502") {
          res.writeHead(502, { "Content-Type": "text/plain" });
          res.end("Bad Gateway");
          return;
        }
        if (kuboMode === "malformed") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ unexpected: true }));
          return;
        }
        const Keys =
          kuboMode === "missing_one"
            ? { [cid1]: { Type: "recursive" }, [cid2]: { Type: "recursive" } }
            : { [cid1]: { Type: "recursive" }, [cid2]: { Type: "recursive" }, [cid3]: { Type: "recursive" } };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Keys }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => kuboRo.listen(0, "127.0.0.1", r));
    const kuboUrl = `http://127.0.0.1:${kuboRo.address().port}`;

    // Also test Private Gateway 429 / 502 / SIWE reject -> "unverified"
    let gwHttpStatus = 200;
    const gwStub = http.createServer((req, res) => {
      if (req.url === "/api/v0/upload/mint-state") {
        res.writeHead(gwHttpStatus, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify(
            gwHttpStatus === 200
              ? { ipfsStatus: "available", pinsAlive: true, missingCids: [] }
              : { error: `HTTP ${gwHttpStatus}` }
          )
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => gwStub.listen(0, "127.0.0.1", r));
    const gwUrl = `http://127.0.0.1:${gwStub.address().port}`;

    try {
      setKuboGatewayEndpoint("");
      setKuboRpcEndpoint(kuboUrl);

      // Expired local hold receipt (t0 - 10s) MUST make checkAndHold fail, yet read-only check MUST succeed ("available")!
      const pastT0 = Date.now() - 10_000_000;
      await recordMintSessionUploadReceipt({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboOrigin: kuboUrl,
        mintSessionId: "expired_hold_ro",
        cids: [cid1, cid2, cid3],
        stage: "committed",
        holdSec: 1,
        maxCommitHoldSec: 2,
        nowMs: pastT0,
      });
      const holdExpired = await checkAndHoldLocalKuboMintSessionPins({
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        kuboRpc: kuboUrl,
        mintSessionId: "expired_hold_ro",
        cids: [cid1, cid2, cid3],
        holdSec: 60,
        maxCommitHoldSec: 120,
      });
      expect(holdExpired.pinsAlive).to.equal(false);
      expect(holdExpired.reason).to.equal("max_commit_hold_expired");

      const roAvail = await checkLocalKuboPinsReadOnly({ cids: [cid1, cid2, cid3], kuboRpc: kuboUrl });
      expect(roAvail).to.deep.equal({ ipfsStatus: "available", missingCids: [] });

      const vAvail = await verifyRegisteredBundleAvailabilityReadOnly({
        kuboRpc: kuboUrl,
        cids: [cid1, cid2, cid3],
      });
      expect(vAvail).to.deep.equal({ ipfsAvailable: true, ipfsStatus: "available", missingCids: [] });

      // Partial CID list (< 3 distinct CIDs) MUST NOT report "available" (never mask missing siblings!)
      const vPartial = await verifyRegisteredBundleAvailabilityReadOnly({
        kuboRpc: kuboUrl,
        cids: [cid1],
      });
      expect(vPartial.ipfsAvailable).to.equal(null);
      expect(vPartial.ipfsStatus).to.equal("unverified");

      // In HTTP browser context, checkLocalKuboPinsReadOnly routes via same-origin /ipfs-rpc/pin/ls (no direct :5001 CORS!)
      const origWin = globalThis.window;
      const origFetch = globalThis.fetch;
      const requestedUrls = [];
      try {
        globalThis.window = { location: { origin: "http://127.0.0.1:4173" } };
        globalThis.fetch = async (url) => {
          requestedUrls.push(String(url));
          return new Response(
            JSON.stringify({ Keys: { [cid1]: {}, [cid2]: {}, [cid3]: {} } }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        };
        const browserProxyRo = await checkLocalKuboPinsReadOnly({
          cids: [cid1, cid2, cid3],
          kuboRpc: "http://127.0.0.1:5001",
        });
        expect(browserProxyRo.ipfsStatus).to.equal("available");
        expect(requestedUrls).to.deep.equal(["/ipfs-rpc/pin/ls?type=recursive"]);
      } finally {
        if (origWin === undefined) delete globalThis.window;
        else globalThis.window = origWin;
        globalThis.fetch = origFetch;
      }

      kuboMode = "missing_one";
      const vMissing = await verifyRegisteredBundleAvailabilityReadOnly({
        kuboRpc: kuboUrl,
        cids: [cid1, cid2, cid3],
      });
      expect(vMissing.ipfsAvailable).to.equal(false);
      expect(vMissing.ipfsStatus).to.equal("missing");
      expect(vMissing.warningCode).to.equal("REGISTERED_ONCHAIN_IPFS_UNAVAILABLE");
      expect(vMissing.missingCids).to.deep.equal([cid3]);

      for (const errMode of ["502", "malformed"]) {
        kuboMode = errMode;
        const vUnver = await verifyRegisteredBundleAvailabilityReadOnly({
          kuboRpc: kuboUrl,
          cids: [cid1, cid2, cid3],
        });
        expect(vUnver.ipfsAvailable).to.equal(null);
        expect(vUnver.ipfsStatus).to.equal("unverified");
        expect(vUnver.warningCode).to.equal("REGISTERED_ONCHAIN_IPFS_UNVERIFIED");
      }

      // Private Gateway 429, 502, and SIWE reject -> ALL return "unverified" (never "missing"!)
      for (const code of [429, 502]) {
        gwHttpStatus = code;
        const gwUnver = await verifyRegisteredBundleAvailabilityReadOnly({
          gatewayUrl: gwUrl,
          signer: donor1,
          account: donor1.address,
          chainId: 31337,
          registryAddress: registry.target,
          dataId: 1,
          cids: [cid1, cid2, cid3],
        });
        expect(gwUnver.ipfsAvailable).to.equal(null);
        expect(gwUnver.ipfsStatus).to.equal("unverified");
        expect(gwUnver.warningCode).to.equal("REGISTERED_ONCHAIN_IPFS_UNVERIFIED");
      }
      const siweRejectSigner = {
        getAddress: async () => donor1.address,
        signMessage: async () => {
          const e = new Error("User rejected SIWE signature");
          e.code = 4001;
          throw e;
        },
      };
      const gwReject = await verifyRegisteredBundleAvailabilityReadOnly({
        gatewayUrl: gwUrl,
        signer: siweRejectSigner,
        account: donor1.address,
        chainId: 31337,
        registryAddress: registry.target,
        dataId: 1,
        cids: [cid1, cid2, cid3],
      });
      expect(gwReject.ipfsAvailable).to.equal(null);
      expect(gwReject.ipfsStatus).to.equal("unverified");
      expect(gwReject.warningCode).to.equal("REGISTERED_ONCHAIN_IPFS_UNVERIFIED");

      // Strict tokenURI catch in gcUnreferencedOrphanPins
      const encodedTid99 = ethers.zeroPadValue(ethers.toBeHex(99n), 32).slice(2);
      const encodedTid100 = ethers.zeroPadValue(ethers.toBeHex(100n), 32).slice(2);
      expect(isExplicitNonexistentTokenRevert({ data: `0x7e273289${encodedTid99}` }, 99n)).to.equal(true);
      expect(isExplicitNonexistentTokenRevert({ data: `0x7e273289${encodedTid100}` }, 99n)).to.equal(false);
      expect(isExplicitNonexistentTokenRevert(new Error("ERC721: invalid token ID"), 99n)).to.equal(true);
      expect(isExplicitNonexistentTokenRevert(new Error("URI query for nonexistent token"), 99n)).to.equal(true);
      expect(isExplicitNonexistentTokenRevert(new Error("RPC connection timeout"), 99n)).to.equal(false);

      const gcStubReg = {
        dataCount: async () => 1n,
        getGenomicData: async (id) => ({
          dataId: id,
          tokenId: 99n,
          rawCiphertextCid: cid1,
          summaryCiphertextCid: cid2,
          metadataCid: cid3,
        }),
      };
      const orphanCid = await computeIpfsCidV0(new TextEncoder().encode("TOKEN_URI_FAIL_CLOSED_ORPHAN"));
      recordStagedOrphanUpload(donor1.address, [orphanCid]);

      // 1) Non-revert RPC error MUST re-throw fail-closed
      let rpcThrew = false;
      try {
        await gcUnreferencedOrphanPins({
          account: donor1.address,
          registry: gcStubReg,
          nft: { tokenURI: async () => { throw new Error("RPC node 503 unavailable"); } },
          kuboRpc: kuboUrl,
          candidateCids: [orphanCid],
        });
      } catch (err) {
        rpcThrew = /503/.test(err.message);
      }
      expect(rpcThrew).to.equal(true);

      // 2) Mismatched ERC721NonexistentToken(100) when expectedTokenId === 99 MUST re-throw fail-closed
      let mismatchThrew = false;
      try {
        await gcUnreferencedOrphanPins({
          account: donor1.address,
          registry: gcStubReg,
          nft: {
            tokenURI: async () => {
              const e = new Error("execution reverted");
              e.data = `0x7e273289${encodedTid100}`;
              throw e;
            },
          },
          kuboRpc: kuboUrl,
          candidateCids: [orphanCid],
        });
      } catch {
        mismatchThrew = true;
      }
      expect(mismatchThrew).to.equal(true);

      // 3) Exact ERC721NonexistentToken(99) is cleanly ignored so orphan GC proceeds
      kuboMode = "all_present";
      const kuboRmServer = http.createServer((req, res) => {
        if (req.url?.startsWith("/api/v0/pin/rm")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ Pins: [orphanCid] }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
      await new Promise((r) => kuboRmServer.listen(0, "127.0.0.1", r));
      try {
        const rmUrl = `http://127.0.0.1:${kuboRmServer.address().port}`;
        const exactOk = await gcUnreferencedOrphanPins({
          account: donor1.address,
          registry: gcStubReg,
          nft: {
            tokenURI: async () => {
              const e = new Error("execution reverted");
              e.data = `0x7e273289${encodedTid99}`;
              throw e;
            },
          },
          kuboRpc: rmUrl,
          candidateCids: [orphanCid],
        });
        expect(exactOk.removed).to.deep.equal([orphanCid]);
      } finally {
        await new Promise((r) => kuboRmServer.close(r));
      }
    } finally {
      clearStagedOrphanUpload(donor1.address);
      await clearMintSessionUploadReceipt({ account: donor1.address, mintSessionId: "expired_hold_ro" }).catch(() => {});
      await new Promise((r) => kuboRo.close(r));
      await new Promise((r) => gwStub.close(r));
    }
  });

  it("IPFS-06 (Direct Mint Pending Hold & Cross-Dataset Form B Isolation): Direct Mint receipt timeout keeps pin holds alive within ceiling without sending cancelled, and reconciling Dataset A while Form B is open never mixes A/B across reloads", async function () {
    const lsMap = new Map();
    const fakePersistStore = {
      getItem: (k) => (lsMap.has(k) ? lsMap.get(k) : null),
      setItem: (k, v) => lsMap.set(k, String(v)),
      removeItem: (k) => lsMap.delete(k),
    };
    const idbStores = { key_pairs: new Map(), vault_capsules: new Map() };
    const prevIdb = globalThis.indexedDB;
    globalThis.indexedDB = {
      open: () => {
        const openReq = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: () => true },
            createObjectStore: () => ({}),
            close: () => {},
            transaction: (storeName) => {
              const storeMap = idbStores[storeName] || (idbStores[storeName] = new Map());
              const tx = { error: null, oncomplete: null, onerror: null, onabort: null, abort: () => {} };
              tx.objectStore = () => ({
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

    const pinnedBlobs = new Map();
    const kuboServer = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (url.pathname === "/api/v0/add") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const body = Buffer.concat(chunks);
        const ct = String(req.headers["content-type"] || "");
        const bMatch = ct.match(/boundary=(?:"([^"]+)"|([^;]+))/i);
        let payload = body;
        if (bMatch) {
          const boundary = `--${(bMatch[1] || bMatch[2]).trim()}`;
          const hEnd = body.indexOf("\r\n\r\n");
          if (hEnd !== -1) {
            const pStart = hEnd + 4;
            const cIdx = body.indexOf(`\r\n${boundary}`, pStart);
            if (cIdx !== -1) payload = body.subarray(pStart, cIdx);
          }
        }
        const cid = await computeIpfsCidV0(new Uint8Array(payload));
        pinnedBlobs.set(cid, Buffer.from(payload));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Hash: cid, Size: String(payload.length) }));
        return;
      }
      if (url.pathname === "/api/v0/pin/ls") {
        const Keys = {};
        for (const c of pinnedBlobs.keys()) Keys[c] = { Type: "recursive" };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Keys }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const gwMintStages = [];
    const gwSessions = new Map();
    let gwNowMs = 1_750_000_000_000;
    const gwMaxHoldMs = 60_000;
    const gwServer = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (url.pathname === "/api/v0/upload") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const body = Buffer.concat(chunks);
        const cid = await computeIpfsCidV0(new Uint8Array(body));
        pinnedBlobs.set(cid, body);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ cid, size: body.length }));
        return;
      }
      if (url.pathname === "/api/v0/upload/mint-state") {
        // Real Gateway GC runs whenever now > orig_created + max_commit_hold_sec
        for (const [k, s] of gwSessions.entries()) {
          if (gwNowMs > s.origCreatedMs + gwMaxHoldMs) {
            for (const c of s.cids) pinnedBlobs.delete(c);
            gwSessions.delete(k);
          }
        }
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const action = String(body.action || "state");
        const sid = String(body.mintSessionId || "");
        if (action === "state") {
          const st = String(body.mintStage || "");
          gwMintStages.push(st);
          if (st === "cancelled" || st === "registered" || st === "failed" || st === "abandoned") {
            gwSessions.delete(sid);
          } else {
            const prev = gwSessions.get(sid);
            gwSessions.set(sid, {
              cids: Array.isArray(body.cids) ? body.cids : prev?.cids || [],
              origCreatedMs: prev ? prev.origCreatedMs : gwNowMs,
              stage: st,
              registerTxHash: body.registerTxHash || prev?.registerTxHash || "",
            });
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (action === "check_registered_pins") {
          const cids = Array.isArray(body.cids) ? body.cids : [];
          const missing = cids.filter((c) => !pinnedBlobs.has(c));
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ipfsStatus: missing.length === 0 ? "available" : "missing",
              pinsAlive: missing.length === 0,
              missingCids: missing,
            })
          );
          return;
        }
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise((r) => kuboServer.listen(0, "127.0.0.1", r));
    await new Promise((r) => gwServer.listen(0, "127.0.0.1", r));
    const kuboUrl = `http://127.0.0.1:${kuboServer.address().port}`;
    const gwUrl = `http://127.0.0.1:${gwServer.address().port}`;

    const prevEnv = {
      KUBO_RPC: process.env.KUBO_RPC,
      IPFS_RPC: process.env.IPFS_RPC,
      KUBO_GATEWAY: process.env.KUBO_GATEWAY,
      IPFS_GATEWAY: process.env.IPFS_GATEWAY,
    };
    process.env.KUBO_RPC = kuboUrl;
    delete process.env.IPFS_RPC;
    process.env.KUBO_GATEWAY = gwUrl;
    delete process.env.IPFS_GATEWAY;
    setKuboRpcEndpoint(kuboUrl);
    setKuboGatewayEndpoint(gwUrl);

    try {
      clearVaultMemoryCache();
      clearBlindTagsMemoryStore();
      const kp = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(donor1.address, kp);

      const txHashDirectTimeout = "0x" + "d1".repeat(32);
      const txHashConfirmA = "0x" + "a1".repeat(32);
      const txHashConfirmB = "0x" + "b2".repeat(32);
      const txHashMissingRec = "0x" + "e3".repeat(32);
      const minedReceipts = new Map();
      let sentDirectTxCalls = 0;
      const directRegSig = registry.interface.getFunction("registerGenomicDataBundle").selector;
      const regLogFor = (id, rawHash, metaCid) =>
        registry.interface.encodeEventLog("GenomicDataRegistered", [
          BigInt(id),
          BigInt(id),
          donor1.address,
          rawHash,
          ethers.parseEther("25"),
          metaCid,
        ]);

      const mockSignerA = {
        getAddress: async () => donor1.address,
        signMessage: async (m) => donor1.signMessage(m),
        provider: {
          getNetwork: async () => ({ chainId: 31337n }),
          getBlockNumber: async () => 20,
          getCode: async () => "0x1234",
          call: async () => ethers.AbiCoder.defaultAbiCoder().encode(["bool"], [false]),
          getTransactionReceipt: async (h) => minedReceipts.get(h) || null,
          getTransaction: async () => ({ hash: txHashDirectTimeout, from: donor1.address, nonce: 0 }),
          getTransactionCount: async () => 0,
        },
        sendTransaction: async (txReq) => {
          sentDirectTxCalls += 1;
          expect(String(txReq?.data || "").startsWith(directRegSig)).to.equal(true);
          return {
            hash: txHashDirectTimeout,
            nonce: 0,
            wait: async () => null,
          };
        },
      };

      const vcfA = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";
      const saltA = "SALT_DATASET_A_001";
      let directTimedOutErr = null;
      try {
        await publishGenomicDataset({
          rawFileText: vcfA,
          subjectId: "DONOR_DIRECT_A",
          disease: "Alcohol Flush Polymorphism",
          geneSymbol: "ALDH2",
          hpoCode: "HP:0001939",
          ancestryRegion: "Vietnamese Kinh",
          priceGeno: "25",
          durationDays: "30",
          blindTagSalt: saltA,
          account: donor1.address,
          signer: mockSignerA,
          registryAddress: registry.target,
          persistStore: fakePersistStore,
          pendingWaitTimeoutMs: 40,
        });
      } catch (err) {
        directTimedOutErr = err;
      }

      // (16-A) Direct Mint broadcast & timed out -> txBroadcastPending=true, Gateway got uploaded+registering and ZERO cancelled!
      expect(directTimedOutErr?.txBroadcastPending).to.equal(true);
      expect(sentDirectTxCalls).to.equal(1);
      expect(gwMintStages).to.deep.equal(["uploaded", "registering"]);
      expect(gwMintStages).to.not.include("cancelled");
      expect(gwSessions.size).to.equal(1);
      const pendingRecA = readInflightMintTxRecord(
        fakePersistStore,
        buildInflightMintScopeKey({ chainId: 31337, registryAddress: registry.target, account: donor1.address })
      );
      expect(pendingRecA?.registerTxHash).to.equal(txHashDirectTimeout);
      expect(hasActiveLocalMintSessionForMultihash(pendingRecA.rawCid)).to.equal(true);

      // Advance simulated Gateway clock past max_commit_hold_sec ceiling, then mine Direct Mint tx late
      gwNowMs += gwMaxHoldMs + 5_000;
      minedReceipts.set(txHashDirectTimeout, {
        status: 1,
        hash: txHashDirectTimeout,
        logs: [regLogFor(200, pendingRecA.rawDataHash, pendingRecA.metadataCid)],
      });
      // Reconcile while Gateway pins were GC'd past ceiling -> honest ipfsStatus="missing"!
      clearVaultMemoryCache();
      clearBlindTagsMemoryStore();
      const vcfB = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr15\t28365618\trs12913832\tA\tG\n";
      const saltB = "SALT_DATASET_B_002";
      const recLateA = await publishGenomicDataset({
        rawFileText: vcfB,
        subjectId: "DONOR_FORM_B",
        disease: "Iris Pigmentation Variation",
        geneSymbol: "HERC2",
        hpoCode: "HP:0000505",
        ancestryRegion: "Global Reference",
        priceGeno: "40",
        durationDays: "60",
        blindTagSalt: saltB,
        account: donor1.address,
        signer: mockSignerA,
        registryAddress: registry.target,
        persistStore: fakePersistStore,
        pendingWaitTimeoutMs: 40,
      });
      expect(sentDirectTxCalls).to.equal(1); // Did NOT mint Form B in the same click!
      expect(recLateA.reconciledInflight).to.equal(true);
      expect(recLateA.dataId).to.equal(200);
      expect(recLateA.ipfsStatus).to.equal("missing");
      expect(recLateA.warningCode).to.equal("REGISTERED_ONCHAIN_IPFS_UNAVAILABLE");
      expect(recLateA.blindTagRecoveryStatus).to.equal("recovered");

      // Reload & inspect IDB: Dataset 200 MUST have saltA + ALDH2, NEVER saltB / HERC2!
      clearVaultMemoryCache();
      clearBlindTagsMemoryStore();
      const hydratedAfterA = await getAllCohortBlindSaltsPersistent(donor1.address);
      const row200 = hydratedAfterA.find((r) => r.scopeId === "200");
      expect(row200?.salt).to.equal(saltA);
      expect(row200?.entries.some((e) => e.value === "ALDH2")).to.equal(true);
      expect(row200?.entries.some((e) => e.value === "HERC2")).to.equal(false);

      // (16-B) Switch to Raw Kubo mode for clean 3-artifact mint A (pinned) -> reload -> Form B reconciles A -> reload -> submit Form B
      delete process.env.KUBO_GATEWAY;
      setKuboGatewayEndpoint("");
      const mockSignerAB = {
        ...mockSignerA,
        sendTransaction: async () => {
          sentDirectTxCalls += 1;
          const h = sentDirectTxCalls === 2 ? txHashConfirmA : txHashConfirmB;
          const nonce = sentDirectTxCalls - 1;
          if (h === txHashConfirmB) {
            minedReceipts.set(txHashConfirmB, {
              status: 1,
              hash: txHashConfirmB,
              logs: [regLogFor(203, "0x" + "02".repeat(32), "QmMetaB")],
            });
          }
          // Dataset A (#201) times out at broadcast -> mines immediately after; Form B (#203) mines right away
          return {
            hash: h,
            nonce,
            wait: async () => minedReceipts.get(h) || null,
          };
        },
      };
      try {
        await publishGenomicDataset({
          rawFileText: vcfA,
          subjectId: "DONOR_ISOLATE_A",
          disease: "Alcohol Flush Polymorphism",
          geneSymbol: "ALDH2",
          hpoCode: "HP:0001939",
          ancestryRegion: "Vietnamese Kinh",
          priceGeno: "25",
          durationDays: "30",
          blindTagSalt: saltA,
          account: donor1.address,
          signer: mockSignerAB,
          registryAddress: registry.target,
          persistStore: fakePersistStore,
          pendingWaitTimeoutMs: 40,
        });
      } catch (e) {
        expect(e?.txBroadcastPending).to.equal(true);
      }
      const pendingA2 = readInflightMintTxRecord(
        fakePersistStore,
        buildInflightMintScopeKey({ chainId: 31337, registryAddress: registry.target, account: donor1.address })
      );
      minedReceipts.set(txHashConfirmA, {
        status: 1,
        hash: txHashConfirmA,
        logs: [regLogFor(201, pendingA2.rawDataHash, pendingA2.metadataCid)],
      });

      // Tab reload BEFORE opening Form B and reconciling A
      clearVaultMemoryCache();
      clearBlindTagsMemoryStore();
      const recA2 = await publishGenomicDataset({
        rawFileText: vcfB,
        subjectId: "DONOR_ISOLATE_B",
        disease: "Iris Pigmentation Variation",
        geneSymbol: "HERC2",
        hpoCode: "HP:0000505",
        ancestryRegion: "Global Reference",
        priceGeno: "40",
        durationDays: "60",
        blindTagSalt: saltB,
        account: donor1.address,
        signer: mockSignerAB,
        registryAddress: registry.target,
        persistStore: fakePersistStore,
        pendingWaitTimeoutMs: 40,
      });
      expect(recA2.reconciledInflight).to.equal(true);
      expect(recA2.dataId).to.equal(201);
      expect(recA2.ipfsStatus).to.equal("available");
      expect(recA2.blindTagRecoveryStatus).to.equal("recovered");
      expect(loadBlindTagsFromMemory(donor1.address)["201"]?.salt).to.equal(saltA);
      expect(loadBlindTagsFromMemory(donor1.address)["201"]?.entries.some((e) => e.value === "HERC2")).to.equal(false);

      // Missing local recovery case (#202): must NOT overwrite Dataset 202 with Form B's saltB/HERC2
      const cidMissing = await computeIpfsCidV0(new TextEncoder().encode("MISSING_LOCAL_RAW"));
      writeInflightMintTxRecord(
        fakePersistStore,
        buildInflightMintScopeKey({ chainId: 31337, registryAddress: registry.target, account: donor1.address }),
        {
          mintSessionId: "ms_missing_rec",
          registerTxHash: txHashMissingRec,
          rawCid: cidMissing,
          summaryCid: pendingA2.summaryCid,
          metadataCid: pendingA2.metadataCid,
          blindTagsCount: 3,
          status: "pending",
        }
      );
      minedReceipts.set(txHashMissingRec, {
        status: 1,
        hash: txHashMissingRec,
        logs: [regLogFor(202, "0x" + "44".repeat(32), pendingA2.metadataCid)],
      });
      clearVaultMemoryCache();
      clearBlindTagsMemoryStore();
      const recMissing = await publishGenomicDataset({
        rawFileText: vcfB,
        subjectId: "DONOR_ISOLATE_B",
        disease: "Iris Pigmentation Variation",
        geneSymbol: "HERC2",
        hpoCode: "HP:0000505",
        ancestryRegion: "Global Reference",
        priceGeno: "40",
        durationDays: "60",
        blindTagSalt: saltB,
        account: donor1.address,
        signer: mockSignerAB,
        registryAddress: registry.target,
        persistStore: fakePersistStore,
        pendingWaitTimeoutMs: 40,
      });
      expect(recMissing.reconciledInflight).to.equal(true);
      expect(recMissing.dataId).to.equal(202);
      expect(recMissing.blindTagRecoveryStatus).to.equal("missing_local_recovery");
      expect(loadBlindTagsFromMemory(donor1.address)["202"]).to.equal(undefined);

      // Submit Form B separately now that pending queue is empty -> mints Dataset 203 with saltB & HERC2
      const mintB = await publishGenomicDataset({
        rawFileText: vcfB,
        subjectId: "DONOR_ISOLATE_B",
        disease: "Iris Pigmentation Variation",
        geneSymbol: "HERC2",
        hpoCode: "HP:0000505",
        ancestryRegion: "Global Reference",
        priceGeno: "40",
        durationDays: "60",
        blindTagSalt: saltB,
        account: donor1.address,
        signer: mockSignerAB,
        registryAddress: registry.target,
        persistStore: fakePersistStore,
        pendingWaitTimeoutMs: 500,
      });
      expect(mintB.resumed).to.equal(false);
      expect(mintB.dataId).to.equal(203);

      // Final reload check: IDB preserves BOTH Dataset 201 (saltA + ALDH2) AND Dataset 203 (saltB + HERC2), 0 cross-write on 202!
      clearVaultMemoryCache();
      clearBlindTagsMemoryStore();
      const finalIdbRows = await getAllCohortBlindSaltsPersistent(donor1.address);
      const row201 = finalIdbRows.find((r) => r.scopeId === "201");
      const row202 = finalIdbRows.find((r) => r.scopeId === "202");
      const row203 = finalIdbRows.find((r) => r.scopeId === "203");
      expect(row201?.salt).to.equal(saltA);
      expect(row201?.entries.some((e) => e.value === "ALDH2")).to.equal(true);
      expect(row201?.entries.some((e) => e.value === "HERC2")).to.equal(false);
      expect(row202).to.equal(undefined);
      expect(row203?.salt).to.equal(saltB);
      expect(row203?.entries.some((e) => e.value === "HERC2")).to.equal(true);
      expect(row203?.entries.some((e) => e.value === "ALDH2")).to.equal(false);

      // #6: Kubo upload failures (HTTP 503 / malformed JSON) preserve structured diagnostics while failing closed
      const { getLastKuboUploadDiagnostic } = await import("../ipfs/kubo_client.js");
      let diagMode = "http_503";
      const failKubo = http.createServer((_req, res) => {
        if (diagMode === "http_503") {
          res.writeHead(503, "Service Unavailable", { "Content-Type": "text/plain" });
          res.end("upstream overloaded");
        } else {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end("{not-valid-json");
        }
      });
      await new Promise((r) => failKubo.listen(0, "127.0.0.1", r));
      try {
        const failRpc = `http://127.0.0.1:${failKubo.address().port}`;
        const bag1 = {};
        const nullRes = await pinFileToKubo(new Uint8Array([1, 2, 3]), "payload.enc", "application/octet-stream", failRpc, { diagnostics: bag1 });
        expect(nullRes).to.equal(null);
        expect(bag1.reason).to.equal("http_error");
        expect(bag1.status).to.equal(503);
        expect(getLastKuboUploadDiagnostic()?.reason).to.equal("http_error");

        let errMsg503 = "";
        try {
          await uploadEncryptedRawData(new Uint8Array([1, 2, 3]), "payload.enc", null, { kuboRpc: failRpc });
        } catch (err) {
          errMsg503 = String(err?.message || "");
        }
        expect(errMsg503).to.include("diagnostic: http_error HTTP 503");

        diagMode = "bad_json";
        const { pinJsonToKubo } = await import("../ipfs/kubo_client.js");
        const bag2 = {};
        const badJsonRes = await pinJsonToKubo({ a: 1 }, "meta.json", failRpc, { diagnostics: bag2 });
        expect(badJsonRes).to.equal(null);
        expect(bag2.reason).to.equal("invalid_json");
      } finally {
        await new Promise((r) => failKubo.close(r));
      }
    } finally {
      clearVaultMemoryCache();
      clearBlindTagsMemoryStore();
      clearStagedOrphanUpload(donor1.address);
      if (prevIdb === undefined) delete globalThis.indexedDB;
      else globalThis.indexedDB = prevIdb;
      if (prevEnv.KUBO_RPC === undefined) delete process.env.KUBO_RPC;
      else process.env.KUBO_RPC = prevEnv.KUBO_RPC;
      if (prevEnv.IPFS_RPC === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevEnv.IPFS_RPC;
      if (prevEnv.KUBO_GATEWAY === undefined) delete process.env.KUBO_GATEWAY;
      else process.env.KUBO_GATEWAY = prevEnv.KUBO_GATEWAY;
      if (prevEnv.IPFS_GATEWAY === undefined) delete process.env.IPFS_GATEWAY;
      else process.env.IPFS_GATEWAY = prevEnv.IPFS_GATEWAY;
      await new Promise((r) => kuboServer.close(r));
      await new Promise((r) => gwServer.close(r));
    }
  });
});
