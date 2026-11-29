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
  getStagedOrphanUploads,
  gcUnreferencedOrphanPins,
} from "../ipfs/pinata_uploader.js";
import { clearKuboLocalRefsCache } from "../ipfs/kubo_client.js";
import { computeDataHash, encryptGenomicData } from "../crypto/client_crypto.js";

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
});
