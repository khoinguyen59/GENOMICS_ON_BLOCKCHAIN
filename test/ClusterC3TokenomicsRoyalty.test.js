import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import {
  aggregateRoyaltyPaidEvents,
  computeWalletDatasetRoyalty,
  selectVaultDatasetsForAccount,
} from "../frontend/src/utils/royaltyAccounting.js";

const CID_RAW = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_SUM = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_META = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_META = `ipfs://${CID_META}`;

describe("Cluster C3 Verification: Tokenomics, Royalty Vault Attribution (ADD-01/SC-13) & Deploy Hygiene (SC-11/SC-15)", function () {
  this.timeout(180000);

  let ethers;
  let governance, walletA, walletB, walletC, primaryBuyer;
  let token, nft, registry;

  beforeEach(async function () {
    ({ ethers } = await hre.network.create());
    [governance, walletA, walletB, walletC, primaryBuyer] = await ethers.getSigners();

    const TokenF = await ethers.getContractFactory("GenomicToken");
    token = await TokenF.deploy(governance.address);
    await token.waitForDeployment();

    const NftF = await ethers.getContractFactory("GenomicNFT");
    nft = await NftF.deploy(governance.address, 1000);
    await nft.waitForDeployment();

    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    registry = await RegF.deploy(token.target, nft.target, governance.address);
    await registry.waitForDeployment();
    await (await nft.connect(governance).setRegistryContract(registry.target)).wait();
  });

  it("A -> B -> C (ADD-01 & SC-13): tracks primary + secondary RoyaltyPaid by (dataId, receiver), credits A accurately after NFT transfer, and never misattributes A's royalty to B", async function () {
    const price = ethers.parseEther("100");
    const duration = 86400 * 30;
    const rawHash = ethers.keccak256(ethers.toUtf8Bytes("c3-a-b-c-royalty"));

    await (await token.connect(governance).transfer(primaryBuyer.address, ethers.parseEther("500"))).wait();
    await (await token.connect(governance).transfer(walletC.address, ethers.parseEther("500"))).wait();

    // 1. Wallet A mints NFT #1 (10% EIP-2981 royalty) and receives a primary sale (emits RoyaltyPaid(1, A, 10 GENO))
    await (
      await registry
        .connect(walletA)
        .registerGenomicData(rawHash, CID_RAW, CID_SUM, CID_META, URI_META, price, duration, 1000)
    ).wait();

    const balABeforePrimary = await token.balanceOf(walletA.address);
    await (await token.connect(primaryBuyer).approve(registry.target, price)).wait();
    await expect(registry.connect(primaryBuyer)["grantAccess(uint256,uint256)"](1n, price))
      .to.emit(registry, "RoyaltyPaid")
      .withArgs(1n, walletA.address, ethers.parseEther("10"));
    expect((await token.balanceOf(walletA.address)) - balABeforePrimary).to.equal(price);

    // 2. Wallet A transfers GenomicNFT #1 to Wallet B
    await (await nft.connect(walletA).transferFrom(walletA.address, walletB.address, 1n)).wait();
    expect(await nft.ownerOf(1n)).to.equal(walletB.address);
    expect(await nft.originalCreatorOf(1n)).to.equal(walletA.address);

    // 3. Wallet C buys access from B (secondary sale: 90 GENO to B, 10 GENO EIP-2981 royalty to A)
    const balABeforeSec = await token.balanceOf(walletA.address);
    const balBBeforeSec = await token.balanceOf(walletB.address);
    await (await token.connect(walletC).approve(registry.target, price)).wait();
    await expect(registry.connect(walletC)["grantAccess(uint256,uint256)"](1n, price))
      .to.emit(registry, "RoyaltyPaid")
      .withArgs(1n, walletA.address, ethers.parseEther("10"));

    expect((await token.balanceOf(walletB.address)) - balBBeforeSec).to.equal(ethers.parseEther("90"));
    expect((await token.balanceOf(walletA.address)) - balABeforeSec).to.equal(ethers.parseEther("10"));

    // 4. Reconcile on-chain RoyaltyPaid logs + Vault view state for BOTH Wallet A and Wallet B
    const royaltyLogs = await registry.queryFilter(registry.filters.RoyaltyPaid(), 0, "latest");
    expect(royaltyLogs.length).to.equal(2);

    const { totalWeiByDataId, receiverMapByDataId } = aggregateRoyaltyPaidEvents(royaltyLogs);
    const onChainData = await registry.getGenomicData(1n);
    const hydratedCatalog = [
      {
        dataId: 1,
        tokenId: 1,
        owner: onChainData.currentOwner,
        originalCreator: await nft.originalCreatorOf(1n),
        accumulatedRoyalty: Number(ethers.formatUnits(totalWeiByDataId.get(1) || 0n, 18)),
        royaltyWeiByReceiver: receiverMapByDataId.get(1) || {},
        royaltyBps: 1000,
        accessCount: Number(onChainData.accessCount),
        status: "Active",
      },
    ];

    // Wallet A Vault check: still sees Dataset #1 via creatorRoyaltyDatasets with exact 20.0 GENO earned (10 primary + 10 secondary)
    const vaultA = selectVaultDatasetsForAccount(hydratedCatalog, walletA.address);
    expect(vaultA.ownedDatasets.length).to.equal(0);
    expect(vaultA.creatorRoyaltyDatasets.length).to.equal(1);
    expect(vaultA.vaultDatasets.length).to.equal(1);
    const royaltyForA = computeWalletDatasetRoyalty(vaultA.vaultDatasets[0], walletA.address);
    expect(royaltyForA.isCurrentNftOwner).to.equal(false);
    expect(royaltyForA.isOriginalCreator).to.equal(true);
    expect(royaltyForA.walletEarnedGeno).to.equal(20);
    expect(royaltyForA.datasetTotalRoyaltyGeno).to.equal(20);

    // Wallet B Vault check: owns NFT #1, walletEarnedGeno MUST be 0 (never falsely credited with A's 20 GENO!), while dataset total stays 20
    const vaultB = selectVaultDatasetsForAccount(hydratedCatalog, walletB.address);
    expect(vaultB.ownedDatasets.length).to.equal(1);
    expect(vaultB.creatorRoyaltyDatasets.length).to.equal(0);
    const royaltyForB = computeWalletDatasetRoyalty(vaultB.vaultDatasets[0], walletB.address);
    expect(royaltyForB.isCurrentNftOwner).to.equal(true);
    expect(royaltyForB.isOriginalCreator).to.equal(false);
    expect(royaltyForB.walletEarnedGeno).to.equal(0);
    expect(royaltyForB.datasetTotalRoyaltyGeno).to.equal(20);
  });

  it("SC-07 & SC-12: enforces 5% recordStudyReuse active-license symmetry, 1-wei secondary rounding floor, and totalSupply burn accounting", async function () {
    const rawHash1 = ethers.keccak256(ethers.toUtf8Bytes("c3-reuse-1wei"));
    await (
      await registry
        .connect(walletA)
        .registerGenomicData(rawHash1, CID_RAW, CID_SUM, CID_META, URI_META, 5n, 3600, 1000)
    ).wait();
    await (await nft.connect(walletA).transferFrom(walletA.address, walletB.address, 1n)).wait();

    await (await token.connect(governance).transfer(walletC.address, ethers.parseEther("100"))).wait();
    await (await token.connect(walletC).approve(registry.target, ethers.parseEther("100"))).wait();

    // 5 wei secondary sale @ 10% -> 1 wei royalty floor to A, 4 wei to B (exact conservation: 4 + 1 == 5)
    const preA = await token.balanceOf(walletA.address);
    const preB = await token.balanceOf(walletB.address);
    await (await registry.connect(walletC)["grantAccess(uint256,uint256)"](1n, 5n)).wait();
    expect((await token.balanceOf(walletA.address)) - preA).to.equal(1n);
    expect((await token.balanceOf(walletB.address)) - preB).to.equal(4n);

    // Expired license blocks recordStudyReuse (INV-16 symmetry)
    await ethers.provider.send("evm_increaseTime", [3601]);
    await ethers.provider.send("evm_mine", []);
    await expect(
      registry.connect(walletC).recordStudyReuse(1n, ethers.id("study-after-expiry"), ethers.parseEther("1"))
    ).to.be.revertedWithCustomError(registry, "AccessExpired");

    // Deflationary burn reduces totalSupply cleanly under MAX_TOTAL_SUPPLY
    const supplyBefore = await token.totalSupply();
    await (await token.connect(governance).burn(ethers.parseEther("1000"))).wait();
    expect(await token.totalSupply()).to.equal(supplyBefore - ethers.parseEther("1000"));
  });

  it("SC-11 & SC-15: deploy.js separates TREASURY_ADDRESS, archives prior manifests on repeat runs, supports REUSE_EXISTING_DEPLOY=1, and passes verify_deployment.js checks", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "genochain-c3-deploy-"));
    const contractsDir = path.join(tmpDir, "contracts");
    const vaultDir = path.join(tmpDir, "vault");
    const historyDir = path.join(tmpDir, "history");
    const hhCli = path.resolve("node_modules/hardhat/dist/src/cli.js");
    const treasuryAddr = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
    const voucherSigner = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65";

    // Part A: Run deploy.js twice on isolated temp dirs (`DEPLOY_TARGET_NETWORK=default`) to prove TREASURY_ADDRESS & manifest archiving
    const baseEnv = {
      ...process.env,
      DEPLOY_TARGET_NETWORK: "default",
      SKIP_SEEDING: "1",
      SKIP_ZK_CEREMONY: "0",
      FAUCET_VOUCHER_SIGNER: voucherSigner,
      TREASURY_ADDRESS: treasuryAddr,
      OUTPUT_CONTRACTS_DIR: contractsDir,
      LOCAL_VAULT_DIR: vaultDir,
      DEPLOY_HISTORY_DIR: historyDir,
    };

    const out1 = execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js"], {
      encoding: "utf8",
      timeout: 60000,
      env: baseEnv,
    });
    expect(out1).to.include(`Transferred 10000000.0 $GENO treasury reserve to ${treasuryAddr}`);
    const manifest1 = JSON.parse(fs.readFileSync(path.join(contractsDir, "contractAddresses.json"), "utf8"));
    expect(manifest1.Treasury).to.equal(treasuryAddr);

    // Second run archives manifest1 into historyDir before writing manifest2
    const out2 = execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js"], {
      encoding: "utf8",
      timeout: 60000,
      env: baseEnv,
    });
    expect(out2).to.include("[HISTORY] Archived previous deployment manifest");
    const historyFiles = fs.readdirSync(historyDir).filter((f) => f.endsWith(".json"));
    expect(historyFiles.length).to.equal(1);
    const archived = JSON.parse(fs.readFileSync(path.join(historyDir, historyFiles[0]), "utf8"));
    expect(archived.GenomicsRegistry).to.equal(manifest1.GenomicsRegistry);

    // Part B: Live localhost `:8545` verification of `REUSE_EXISTING_DEPLOY=1` + `verify_deployment.js` new checks
    const port8545Busy = await new Promise((resolve) => {
      const sock = net.createConnection({ host: "127.0.0.1", port: 8545 });
      sock.once("connect", () => {
        sock.destroy();
        resolve(true);
      });
      sock.once("error", () => resolve(false));
    });

    if (!port8545Busy) {
      const hh8545 = spawn(
        process.execPath,
        [hhCli, "node", "--hostname", "127.0.0.1", "--port", "8545"],
        { stdio: ["ignore", "pipe", "pipe"], windowsHide: true }
      );
      try {
        await new Promise((resolve, reject) => {
          const t = setTimeout(() => reject(new Error("8545 node timeout")), 25000);
          hh8545.stdout.on("data", (c) => {
            if (String(c).includes("Started HTTP and WebSocket JSON-RPC server")) {
              clearTimeout(t);
              resolve();
            }
          });
        });

        const liveDir = path.join(tmpDir, "live_contracts");
        const liveEnv = {
          ...baseEnv,
          DEPLOY_TARGET_NETWORK: "localhost",
          OUTPUT_CONTRACTS_DIR: liveDir,
          ENABLE_COMMIT_REVEAL: "1",
        };
        execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"], {
          encoding: "utf8",
          timeout: 60000,
          env: liveEnv,
        });
        const liveManifestBefore = JSON.parse(fs.readFileSync(path.join(liveDir, "contractAddresses.json"), "utf8"));

        // Re-run with REUSE_EXISTING_DEPLOY=1 -> reuses exact same live contract addresses!
        const reuseOut = execFileSync(
          process.execPath,
          [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"],
          {
            encoding: "utf8",
            timeout: 60000,
            env: { ...liveEnv, REUSE_EXISTING_DEPLOY: "1" },
          }
        );
        expect(reuseOut).to.include("[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 -> Reusing live contract suite");
        const liveManifestAfter = JSON.parse(fs.readFileSync(path.join(liveDir, "contractAddresses.json"), "utf8"));
        expect(liveManifestAfter.GenomicsRegistry).to.equal(liveManifestBefore.GenomicsRegistry);

        // Run verify_deployment.js -> checks default royalty, faucetSigner, deployer gas/GENO, and Treasury reserve!
        const verifyOut = execFileSync(
          process.execPath,
          [hhCli, "run", "--no-compile", "scripts/deploy/verify_deployment.js", "--network", "localhost"],
          {
            encoding: "utf8",
            timeout: 60000,
            env: liveEnv,
          }
        );
        expect(verifyOut).to.include("GenomicNFT default EIP-2981 royalty configured within MAX_ROYALTY_BPS");
        expect(verifyOut).to.include("GenomicToken.faucetSigner() state consistent with voucher policy");
        expect(verifyOut).to.include("Deployer account native gas balance > 0");
        expect(verifyOut).to.include("Configured Treasury holds non-zero GENO reserve");
        expect(verifyOut).to.include("GenomicZkVerifier.verificationKeyHash() matches expected ceremony VK_HASH");
        expect(verifyOut).to.include("failures=0, warnings=0");

        // F-06 / SC-02: deploy.js fails fast BEFORE sending any transaction (0 blocks mined) on invalid/out-of-range MAX_BOUNTY_DURATION_SEC
        const getBlockNum8545 = async () => {
          const r = await fetch("http://127.0.0.1:8545", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }),
          });
          const j = await r.json();
          return BigInt(j.result);
        };
        const blkBeforeBadDur = await getBlockNum8545();
        for (const badVal of ["not_a_number", "99", String(366 * 86400)]) {
          let badDurFailed = false;
          try {
            execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"], {
              encoding: "utf8",
              timeout: 30000,
              env: { ...liveEnv, MAX_BOUNTY_DURATION_SEC: badVal },
            });
          } catch {
            badDurFailed = true;
          }
          expect(badDurFailed, `Expected fail-fast for MAX_BOUNTY_DURATION_SEC=${badVal}`).to.equal(true);
        }
        const blkAfterBadDur = await getBlockNum8545();
        expect(blkAfterBadDur, "SC-02: failed MAX_BOUNTY_DURATION_SEC must consume 0 blocks/gas").to.equal(blkBeforeBadDur);

        // SC-15: REUSE_EXISTING_DEPLOY=1 rejects drifted GenomicNFT wiring, unconfigured vkEpoch, VK hash mismatch & fail-closed DEPLOY_HISTORY_DIR I/O error
        const driftedDir = path.join(tmpDir, "drifted_nft_contracts");
        fs.mkdirSync(driftedDir, { recursive: true });
        fs.writeFileSync(
          path.join(driftedDir, "contractAddresses.json"),
          JSON.stringify({ ...liveManifestAfter, GenomicNFT: liveManifestAfter.GenomicToken }, null, 2)
        );
        let driftedReuseErr = "";
        try {
          execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"], {
            encoding: "utf8",
            timeout: 30000,
            env: { ...liveEnv, OUTPUT_CONTRACTS_DIR: driftedDir, REUSE_EXISTING_DEPLOY: "1" },
          });
        } catch (err) {
          driftedReuseErr = `${err.stdout || ""}\n${err.stderr || ""}\n${err.message || ""}`;
        }
        expect(driftedReuseErr).to.match(/wiring mismatch/i);

        // SC-15: Fail-closed DEPLOY_HISTORY_DIR I/O error aborts BEFORE overwriting contractAddresses.json
        const badHistFile = path.join(tmpDir, "not_a_directory_file");
        fs.writeFileSync(badHistFile, "blocker");
        const origManifestBeforeIoErr = fs.readFileSync(path.join(liveDir, "contractAddresses.json"), "utf8");
        let histIoErr = "";
        try {
          execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"], {
            encoding: "utf8",
            timeout: 60000,
            env: { ...liveEnv, DEPLOY_HISTORY_DIR: badHistFile },
          });
        } catch (err) {
          histIoErr = `${err.stdout || ""}\n${err.stderr || ""}\n${err.message || ""}`;
        }
        expect(histIoErr).to.match(/Fail-closed abort|unable to archive/i);
        expect(fs.readFileSync(path.join(liveDir, "contractAddresses.json"), "utf8")).to.equal(origManifestBeforeIoErr);

        const unconfigVkDir = path.join(tmpDir, "unconfig_vk_contracts");
        execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"], {
          encoding: "utf8",
          timeout: 60000,
          env: { ...liveEnv, OUTPUT_CONTRACTS_DIR: unconfigVkDir, SKIP_ZK_CEREMONY: "1" },
        });
        let reuseUnconfigVkErr = "";
        try {
          execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"], {
            encoding: "utf8",
            timeout: 30000,
            env: { ...liveEnv, OUTPUT_CONTRACTS_DIR: unconfigVkDir, SKIP_ZK_CEREMONY: "0", REUSE_EXISTING_DEPLOY: "1" },
          });
        } catch (err) {
          reuseUnconfigVkErr = `${err.stdout || ""}\n${err.stderr || ""}\n${err.message || ""}`;
        }
        expect(reuseUnconfigVkErr).to.match(/ZK VK unconfigured|vkEpoch/i);

        // SC-15: REUSE_EXISTING_DEPLOY=1 rejects mismatched expected VK hash
        const altVkPath = path.join(tmpDir, "alt_vk.json");
        const realVkObj = JSON.parse(fs.readFileSync(path.resolve("frontend/public/zk/verification_key.json"), "utf8"));
        const altVkObj = structuredClone(realVkObj);
        altVkObj.vk_alpha_1[0] = String(BigInt(altVkObj.vk_alpha_1[0]) + 1n);
        fs.writeFileSync(altVkPath, JSON.stringify(altVkObj, null, 2));
        let reuseVkMismatchErr = "";
        try {
          execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "localhost"], {
            encoding: "utf8",
            timeout: 30000,
            env: {
              ...liveEnv,
              OUTPUT_CONTRACTS_DIR: liveDir,
              REUSE_EXISTING_DEPLOY: "1",
              VERIFIED_ZK_CEREMONY_VK_PATH: altVkPath,
            },
          });
        } catch (err) {
          reuseVkMismatchErr = `${err.stdout || ""}\n${err.stderr || ""}\n${err.message || ""}`;
        }
        expect(reuseVkMismatchErr).to.match(/verificationKeyHash mismatch/i);

        let numsVkRejected = false;
        try {
          execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/verify_deployment.js", "--network", "localhost"], {
            encoding: "utf8",
            timeout: 30000,
            env: { ...liveEnv, OUTPUT_CONTRACTS_DIR: unconfigVkDir, SKIP_ZK_CEREMONY: "0" },
          });
        } catch {
          numsVkRejected = true;
        }
        expect(numsVkRejected, "verify_deployment.js must reject uninitialized constructor NUMS VK_HASH").to.equal(true);

        // F-11: Simulated non-local (Sepolia chainId=11155111 vs Base Mainnet chainId=8453) JSON-RPC proxy:
        //       verify_deployment.js honors ALLOW_EOA_OWNER_NONLOCAL=1 with [WARN] on testnet,
        //       but fails closed when unset OR on Mainnet even if ALLOW_EOA_OWNER_NONLOCAL=1!
        const http = await import("node:http");
        const { execFile } = await import("node:child_process");
        const execFileAsync = (cmd, args, opts) =>
          new Promise((resolve, reject) => {
            execFile(cmd, args, opts, (err, stdout, stderr) => {
              if (err) {
                err.stdout = stdout;
                err.stderr = stderr;
                reject(err);
              } else {
                resolve({ stdout, stderr });
              }
            });
          });
        let simulatedChainHex = "0xaa36a7"; // 11155111 (Sepolia)
        let simulatedNetVer = "11155111";
        const sepoliaProxy = http.createServer((req, res) => {
          const chunks = [];
          req.on("data", (c) => chunks.push(c));
          req.on("end", async () => {
            const rawBody = Buffer.concat(chunks).toString("utf8");
            let parsed = null;
            try { parsed = JSON.parse(rawBody); } catch {}
            const rewriteOne = (item) => {
              if (item && item.method === "eth_chainId") {
                return { jsonrpc: "2.0", id: item.id, result: simulatedChainHex };
              }
              if (item && item.method === "net_version") {
                return { jsonrpc: "2.0", id: item.id, result: simulatedNetVer };
              }
              return null;
            };
            if (Array.isArray(parsed)) {
              const fwd = await fetch("http://127.0.0.1:8545", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: rawBody,
              });
              const upstream = await fwd.json();
              const patched = upstream.map((u, idx) => rewriteOne(parsed[idx]) || u);
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify(patched));
              return;
            }
            const direct = rewriteOne(parsed);
            if (direct) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify(direct));
              return;
            }
            const fwd = await fetch("http://127.0.0.1:8545", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: rawBody,
            });
            const txt = await fwd.text();
            res.writeHead(fwd.status, { "Content-Type": "application/json" });
            res.end(txt);
          });
        });
        await new Promise((r) => sepoliaProxy.listen(0, "127.0.0.1", r));
        try {
          const proxyUrl = `http://127.0.0.1:${sepoliaProxy.address().port}`;
          const sepDir = path.join(tmpDir, "sepolia_sim_contracts");
          fs.mkdirSync(sepDir, { recursive: true });
          fs.writeFileSync(
            path.join(sepDir, "contractAddresses.json"),
            JSON.stringify({ ...liveManifestAfter, chainId: 11155111 }, null, 2)
          );
          const hh0Pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
          const sepEnv = {
            ...baseEnv,
            DEPLOY_TARGET_NETWORK: "sepolia",
            SEPOLIA_RPC_URL: proxyUrl,
            SEPOLIA_DEPLOYER_PRIVATE_KEY: hh0Pk,
            OUTPUT_CONTRACTS_DIR: sepDir,
          };

          const { stdout: sepVerifyWarn, stderr: sepVerifyStderr } = await execFileAsync(
            process.execPath,
            [hhCli, "run", "--no-compile", "scripts/deploy/verify_deployment.js", "--network", "sepolia"],
            {
              encoding: "utf8",
              timeout: 30000,
              env: { ...sepEnv, ALLOW_EOA_OWNER_NONLOCAL: "1", ALLOW_DEV_ZK_VK_ON_NONLOCAL: "1" },
            }
          );
          expect(`${sepVerifyWarn}\n${sepVerifyStderr}`).to.include("[WARN]");
          expect(sepVerifyWarn).to.include("failures=0");

          let sepNoDevVkFlagFailed = false;
          try {
            await execFileAsync(
              process.execPath,
              [hhCli, "run", "--no-compile", "scripts/deploy/verify_deployment.js", "--network", "sepolia"],
              {
                encoding: "utf8",
                timeout: 30000,
                env: {
                  ...sepEnv,
                  ALLOW_EOA_OWNER_NONLOCAL: "1",
                  ALLOW_DEV_ZK_VK_ON_NONLOCAL: "0",
                  VERIFIED_ZK_CEREMONY_VK_PATH: path.resolve("frontend/public/zk/verification_key.json"),
                },
              }
            );
          } catch {
            sepNoDevVkFlagFailed = true;
          }
          expect(sepNoDevVkFlagFailed, "verify_deployment.js must fail closed on non-local dev VK even when supplied via VERIFIED_ZK_CEREMONY_VK_PATH without ALLOW_DEV_ZK_VK_ON_NONLOCAL=1").to.equal(true);

          // ZK-04: Sepolia testnet WITH ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 and dev VK via VERIFIED_ZK_CEREMONY_VK_PATH passes with [WARN]
          const { stdout: sepCeremonyDevWarn, stderr: sepCeremonyDevStderr } = await execFileAsync(
            process.execPath,
            [hhCli, "run", "--no-compile", "scripts/deploy/verify_deployment.js", "--network", "sepolia"],
            {
              encoding: "utf8",
              timeout: 30000,
              env: {
                ...sepEnv,
                ALLOW_EOA_OWNER_NONLOCAL: "1",
                ALLOW_DEV_ZK_VK_ON_NONLOCAL: "1",
                VERIFIED_ZK_CEREMONY_VK_PATH: path.resolve("frontend/public/zk/verification_key.json"),
              },
            }
          );
          expect(`${sepCeremonyDevWarn}\n${sepCeremonyDevStderr}`).to.include("[WARN]");
          expect(sepCeremonyDevWarn).to.include("failures=0");

          let sepNoFlagFailed = false;
          try {
            await execFileAsync(
              process.execPath,
              [hhCli, "run", "--no-compile", "scripts/deploy/verify_deployment.js", "--network", "sepolia"],
              {
                encoding: "utf8",
                timeout: 30000,
                env: { ...sepEnv, ALLOW_EOA_OWNER_NONLOCAL: "0" },
              }
            );
          } catch {
            sepNoFlagFailed = true;
          }
          expect(sepNoFlagFailed, "verify_deployment.js must fail closed on testnet without ALLOW_EOA_OWNER_NONLOCAL=1").to.equal(true);

          simulatedChainHex = "0x2105";
          simulatedNetVer = "8453";
          fs.writeFileSync(
            path.join(sepDir, "contractAddresses.json"),
            JSON.stringify({ ...liveManifestAfter, chainId: 8453 }, null, 2)
          );
          let mainnetBypassBlocked = false;
          try {
            await execFileAsync(
              process.execPath,
              [hhCli, "run", "--no-compile", "scripts/deploy/verify_deployment.js", "--network", "base"],
              {
                encoding: "utf8",
                timeout: 30000,
                env: {
                  ...sepEnv,
                  DEPLOY_TARGET_NETWORK: "base",
                  BASE_MAINNET_RPC_URL: proxyUrl,
                  BASE_MAINNET_DEPLOYER_PRIVATE_KEY: hh0Pk,
                  ALLOW_EOA_OWNER_NONLOCAL: "1",
                  ALLOW_DEV_ZK_VK_ON_NONLOCAL: "1",
                  VERIFIED_ZK_CEREMONY_VK_PATH: path.resolve("frontend/public/zk/verification_key.json"),
                },
              }
            );
          } catch (err) {
            const combined = `${err.stdout || ""}\n${err.stderr || ""}`;
            mainnetBypassBlocked = /8453|strictly prohibited on mainnet/i.test(combined);
          }
          expect(mainnetBypassBlocked, "KNOWN_DEV_LOCAL_VK_HASH & ALLOW_EOA_OWNER_NONLOCAL=1 must NEVER bypass Mainnet (8453) checks").to.equal(true);

          // ZK-04: deploy.js also strictly rejects dev VK passed via VERIFIED_ZK_CEREMONY_VK_PATH on Base Mainnet (8453) even with ALLOW_DEV_ZK_VK_ON_NONLOCAL=1
          let baseDeployDevVkBlocked = false;
          try {
            await execFileAsync(
              process.execPath,
              [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "base"],
              {
                encoding: "utf8",
                timeout: 30000,
                env: {
                  ...sepEnv,
                  DEPLOY_TARGET_NETWORK: "base",
                  BASE_MAINNET_RPC_URL: proxyUrl,
                  BASE_MAINNET_DEPLOYER_PRIVATE_KEY: hh0Pk,
                  ENABLE_TIMELOCK: "1",
                  DISABLE_FAUCET: "1",
                  SKIP_SEEDING: "1",
                  TIMELOCK_PROPOSERS: treasuryAddr,
                  TIMELOCK_EXECUTORS: treasuryAddr,
                  ALLOW_DEV_ZK_VK_ON_NONLOCAL: "1",
                  VERIFIED_ZK_CEREMONY_VK_PATH: path.resolve("frontend/public/zk/verification_key.json"),
                },
              }
            );
          } catch (err) {
            const combined = `${err.stdout || ""}\n${err.stderr || ""}`;
            baseDeployDevVkBlocked = /strictly prohibited on mainnet chainId=8453/i.test(combined);
          }
          expect(baseDeployDevVkBlocked, "deploy.js must strictly block KNOWN_DEV_LOCAL_VK_HASH via VERIFIED_ZK_CEREMONY_VK_PATH on Base Mainnet (8453)").to.equal(true);
        } finally {
          sepoliaProxy.close();
        }
      } finally {
        try {
          hh8545.kill();
        } catch {}
      }
    }

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
