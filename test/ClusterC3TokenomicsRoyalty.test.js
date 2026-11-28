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

    const out1 = execFileSync(process.execPath, [hhCli, "run", "scripts/deploy/deploy.js"], {
      encoding: "utf8",
      timeout: 60000,
      env: baseEnv,
    });
    expect(out1).to.include(`Transferred 10000000.0 $GENO treasury reserve to ${treasuryAddr}`);
    const manifest1 = JSON.parse(fs.readFileSync(path.join(contractsDir, "contractAddresses.json"), "utf8"));
    expect(manifest1.Treasury).to.equal(treasuryAddr);

    // Second run archives manifest1 into historyDir before writing manifest2
    const out2 = execFileSync(process.execPath, [hhCli, "run", "scripts/deploy/deploy.js"], {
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
        };
        execFileSync(process.execPath, [hhCli, "run", "scripts/deploy/deploy.js", "--network", "localhost"], {
          encoding: "utf8",
          timeout: 60000,
          env: liveEnv,
        });
        const liveManifestBefore = JSON.parse(fs.readFileSync(path.join(liveDir, "contractAddresses.json"), "utf8"));

        // Re-run with REUSE_EXISTING_DEPLOY=1 -> reuses exact same live contract addresses!
        const reuseOut = execFileSync(
          process.execPath,
          [hhCli, "run", "scripts/deploy/deploy.js", "--network", "localhost"],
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
          [hhCli, "run", "scripts/deploy/verify_deployment.js", "--network", "localhost"],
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
        expect(verifyOut).to.include("failures=0, warnings=0");
      } finally {
        try {
          hh8545.kill();
        } catch {}
      }
    }

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
