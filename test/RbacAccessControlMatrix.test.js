import { expect } from "chai";
import hre from "hardhat";
import { execFileSync } from "node:child_process";
import {
  encryptGenomicData,
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
} from "../crypto/client_crypto.js";
import { resolvePythonBin } from "../scripts/audit/python_bin_helper.mjs";

const CID_RAW = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_SUMMARY = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_META = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const TOKEN_URI = `ipfs://${CID_META}`;

describe("C2 RBAC Access Control Matrix Verification (SPEC-RBAC-08 / SC-05)", function () {
  this.timeout(120000);

  let ethers;
  let governance, proposer, executor, donor, secondaryOwner, buyer, dispatcher, worker, sponsor, stranger;
  let token, nft, registry, zkVerifier, timelock, metadataStore, escrowEngine;
  const PRICE = 100n * 10n ** 18n;
  const DURATION = 86400;

  beforeEach(async function () {
    ({ ethers } = await hre.network.create());
    [governance, proposer, executor, donor, secondaryOwner, buyer, dispatcher, worker, sponsor, stranger] =
      await ethers.getSigners();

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

    const ZkF = await ethers.getContractFactory("GenomicZkVerifier");
    zkVerifier = await ZkF.deploy(token.target);
    await zkVerifier.waitForDeployment();
    await (await registry.connect(governance).setZkVerifier(zkVerifier.target)).wait();

    metadataStore = await ethers.getContractAt("GenomicsMetadataStore", await registry.metadataStore());
    escrowEngine = await ethers.getContractAt("GenomicsEscrowEngine", await registry.escrowEngine());

    const TimelockF = await ethers.getContractFactory("GenomicTimelock");
    timelock = await TimelockF.deploy(3600, [proposer.address], [executor.address], ethers.ZeroAddress);
    await timelock.waitForDeployment();
  });

  it("enforces onlyRegistry isolation across GenomicNFT, GenomicsMetadataStore, GenomicsEscrowEngine, and transfer hooks", async function () {
    const rawHash = ethers.keccak256(ethers.toUtf8Bytes("rbac-only-registry"));

    await expect(
      nft.connect(stranger).mintGenomicNFT(stranger.address, TOKEN_URI, rawHash, CID_RAW, CID_SUMMARY, CID_META, 1000)
    ).to.be.revertedWithCustomError(nft, "OnlyRegistry");
    await expect(
      nft.connect(governance).mintGenomicNFT(governance.address, TOKEN_URI, rawHash, CID_RAW, CID_SUMMARY, CID_META, 1000)
    ).to.be.revertedWithCustomError(nft, "OnlyRegistry");

    await expect(
      metadataStore.connect(stranger).createItem(1n, 1n, stranger.address, rawHash, PRICE, DURATION)
    ).to.be.revertedWithCustomError(metadataStore, "NotDataOwner");
    await expect(
      metadataStore.connect(governance).setCommitRevealRequired(true)
    ).to.be.revertedWithCustomError(metadataStore, "NotDataOwner");

    await expect(
      escrowEngine.connect(stranger).dispute(1n, stranger.address)
    ).to.be.revertedWithCustomError(escrowEngine, "NotDataOwner");
    await expect(
      escrowEngine.connect(governance).setManualRelease(1n, stranger.address, true)
    ).to.be.revertedWithCustomError(escrowEngine, "NotDataOwner");

    await expect(
      registry.connect(stranger).resetAuthorizedWorkersForToken(1n)
    ).to.be.revertedWithCustomError(registry, "NotDataOwner");
  });

  it("enforces onlyOwner, Ownable2Step, OwnershipRenunciationDisabled, and GenomicTimelock proposer/executor RBAC", async function () {
    await expect(token.connect(stranger).mint(stranger.address, 1000n))
      .to.be.revertedWithCustomError(token, "OwnableUnauthorizedAccount");
    await expect(token.connect(stranger).setFaucetConfig(false, false, ethers.ZeroAddress))
      .to.be.revertedWithCustomError(token, "OwnableUnauthorizedAccount");
    await expect(registry.connect(stranger).setCapsuleDispatcher(dispatcher.address))
      .to.be.revertedWithCustomError(registry, "OwnableUnauthorizedAccount");
    await expect(zkVerifier.connect(stranger).setApprovedLabAttestor(stranger.address, true))
      .to.be.revertedWithCustomError(zkVerifier, "OwnableUnauthorizedAccount");

    // Single-tx ownership renunciation is permanently disabled across all 4 core contracts
    await expect(token.connect(governance).renounceOwnership())
      .to.be.revertedWithCustomError(token, "OwnershipRenunciationDisabled");
    await expect(nft.connect(governance).renounceOwnership())
      .to.be.revertedWithCustomError(nft, "OwnershipRenunciationDisabled");
    await expect(registry.connect(governance).renounceOwnership())
      .to.be.revertedWithCustomError(registry, "OwnershipRenunciationDisabled");
    await expect(zkVerifier.connect(governance).renounceOwnership())
      .to.be.revertedWithCustomError(zkVerifier, "OwnershipRenunciationDisabled");

    // Two-step handoff of GenomicsRegistry to GenomicTimelock
    await (await registry.connect(governance).transferOwnership(timelock.target)).wait();
    await expect(registry.connect(stranger).acceptOwnership())
      .to.be.revertedWithCustomError(registry, "OwnableUnauthorizedAccount");

    const acceptData = registry.interface.encodeFunctionData("acceptOwnership");
    const salt = ethers.id("rbac-accept-ownership");

    // Stranger cannot schedule on GenomicTimelock (missing PROPOSER_ROLE)
    await expect(
      timelock.connect(stranger).schedule(registry.target, 0, acceptData, ethers.ZeroHash, salt, 3600)
    ).to.be.revertedWithCustomError(timelock, "AccessControlUnauthorizedAccount");

    // Proposer schedules; stranger cannot execute even after delay (missing EXECUTOR_ROLE)
    await (await timelock.connect(proposer).schedule(registry.target, 0, acceptData, ethers.ZeroHash, salt, 3600)).wait();
    await ethers.provider.send("evm_increaseTime", [3601]);
    await ethers.provider.send("evm_mine", []);

    await expect(
      timelock.connect(stranger).execute(registry.target, 0, acceptData, ethers.ZeroHash, salt)
    ).to.be.revertedWithCustomError(timelock, "AccessControlUnauthorizedAccount");

    await (await timelock.connect(executor).execute(registry.target, 0, acceptData, ethers.ZeroHash, salt)).wait();
    expect(await registry.owner()).to.equal(timelock.target);

    // Former EOA governance owner is now rejected on onlyOwner calls
    await expect(registry.connect(governance).setCommitRevealRequired(true))
      .to.be.revertedWithCustomError(registry, "OwnableUnauthorizedAccount");
  });

  it("enforces NotDataOwner, dispatcherDisabled opt-out, NFT transfer worker reset, and ConsentPermanentlyRevoked", async function () {
    const enc = await encryptGenomicData("chr1\t100\trs1\tA\tG\t99\tPASS\t.");
    await (
      await registry
        .connect(donor)
        .registerGenomicData(enc.rawDataHash, CID_RAW, CID_SUMMARY, CID_META, TOKEN_URI, PRICE, DURATION, 1000)
    ).wait();

    const buyerKp = await generateAsymmetricKeyPair(false);
    const buyerPub = await exportPublicKey(buyerKp.publicKey);
    await (await registry.connect(buyer).registerResearcherPublicKey(buyerPub)).wait();
    await (await token.connect(governance).transfer(buyer.address, PRICE * 3n)).wait();
    await (await token.connect(buyer).approve(registry.target, PRICE * 3n)).wait();
    await (await registry.connect(buyer)["grantAccess(uint256,uint256)"](1n, PRICE)).wait();

    // Stranger rejected on owner-only dataset mutators
    await expect(registry.connect(stranger).updateDataPrice(1n, PRICE * 2n))
      .to.be.revertedWithCustomError(registry, "NotDataOwner");
    await expect(registry.connect(stranger).updateDataStatus(1n, 1))
      .to.be.revertedWithCustomError(registry, "NotDataOwner");
    await expect(registry.connect(stranger).grantDirectAccess(1n, stranger.address))
      .to.be.revertedWithCustomError(registry, "NotDataOwner");

    // Global dispatcher blocked when donor opts out (dispatcherDisabled[1] = true)
    await (await registry.connect(governance).setCapsuleDispatcher(dispatcher.address)).wait();
    await (await registry.connect(donor).setDispatcherOptOut(1n, true)).wait();
    const capsule = await packageKeyCapsule(enc.keyHex, buyerPub, buyer.address, donor.address);
    await expect(registry.connect(dispatcher).storeTransformedCapsule(1n, buyer.address, capsule))
      .to.be.revertedWithCustomError(registry, "NotDataOwner");

    // Per-dataset worker authorized by donor succeeds, then is automatically revoked on ERC-721 transfer
    await (await registry.connect(donor).setAuthorizedCapsuleWorker(1n, worker.address, true)).wait();
    expect(await registry.isAuthorizedWorker(1n, worker.address)).to.equal(true);

    await (await nft.connect(donor).transferFrom(donor.address, secondaryOwner.address, 1n)).wait();
    expect(await registry.isAuthorizedWorker(1n, worker.address)).to.equal(false);
    await expect(registry.connect(donor).updateDataPrice(1n, PRICE * 2n))
      .to.be.revertedWithCustomError(registry, "NotDataOwner");
    await expect(registry.connect(worker).storeTransformedCapsule(1n, buyer.address, capsule))
      .to.be.revertedWithCustomError(registry, "NotDataOwner");

    // Secondary owner delivers capsule, then revokes dataset -> ConsentPermanentlyRevoked blocks resurrection
    await (await registry.connect(secondaryOwner).storeTransformedCapsule(1n, buyer.address, capsule)).wait();
    await expect(registry.connect(stranger).getTransformedCapsule(1n))
      .to.be.revertedWithCustomError(registry, "AccessNotGranted");

    await (await registry.connect(secondaryOwner).updateDataStatus(1n, 2)).wait();
    await expect(registry.connect(secondaryOwner).updateDataStatus(1n, 0))
      .to.be.revertedWithCustomError(registry, "ConsentPermanentlyRevoked");
    await expect(registry.connect(buyer).getTransformedCapsule(1n))
      .to.be.revertedWithCustomError(registry, "DataNotActive");
  });

  it("enforces ZK Bounty sponsor & lab attestation RBAC and live SIWE Gateway 401/403/200 enforcement", async function () {
    // 1. ZK Bounty RBAC: unattested bounty rejected while requireLabAttestation == true; non-sponsor cannot close
    const traitId = ethers.id("ALDH2_rs671");
    await (await token.connect(governance).transfer(sponsor.address, PRICE * 2n)).wait();
    await (await token.connect(sponsor).approve(zkVerifier.target, PRICE * 2n)).wait();

    await expect(
      zkVerifier.connect(sponsor).createZkBounty(traitId, "ALDH2 Cohort", 10n * 10n ** 18n, 2, 3600)
    ).to.be.revertedWithCustomError(zkVerifier, "LabAttestationRequired");

    await (await zkVerifier.connect(governance).setApprovedLabAttestor(worker.address, true)).wait();
    await (
      await zkVerifier
        .connect(sponsor)
        .createAttestedZkBounty(traitId, "ALDH2 Attested Cohort", 10n * 10n ** 18n, 2, 3600, worker.address)
    ).wait();

    await ethers.provider.send("evm_increaseTime", [3601]);
    await ethers.provider.send("evm_mine", []);
    await expect(zkVerifier.connect(stranger).closeExpiredBounty(1n))
      .to.be.revertedWithCustomError(zkVerifier, "OnlyBountySponsor");
    await (await zkVerifier.connect(sponsor).closeExpiredBounty(1n)).wait();

    // 2. Off-chain SIWE Private IPFS Access Gateway RBAC: 401 unauthenticated, 403 stranger, 200 granted buyer
    const pyCheck = String.raw`
import io, os, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CHAIN_ID = 31337
REG = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
OWNER = Account.create()
BUYER = Account.create()
STRANGER = Account.create()
CID_PRIV = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_META = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"

class MockReg:
    def is_connected(self): return True
    def get_all_datasets(self):
        return [{"dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address, "rawCid": CID_PRIV, "summaryCid": "", "metadataCid": CID_META, "status": 0}]
    def get_genomic_data(self, d):
        return self.get_all_datasets()[0]
    def has_active_access(self, d, addr):
        return addr.lower() in {OWNER.address.lower(), BUYER.address.lower()}
    def check_uploader_eligibility_with_status(self, addr, min_wei=0, min_geno=0):
        return addr.lower() == OWNER.address.lower(), "ok", False

class MockKubo:
    def health_check(self): return True
    def open_cid_stream(self, cid):
        return io.BytesIO(b"encrypted-genomic-payload")

def make_headers(acct, nonce):
    now = int(time.time())
    msg = gw.build_siwe_auth_message(CHAIN_ID, REG, 1, CID_PRIV, acct.address, now, nonce)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "X-GenoChain-Data-Id": "1",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(now),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
    }

def fetch_status(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

with tempfile.TemporaryDirectory() as td:
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
        registry_adapter=MockReg(), kubo_adapter=MockKubo(),
        state_db_path=os.path.join(td, "rbac.sqlite"),
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        st_unauth, _ = fetch_status(f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}")
        assert st_unauth == 401, f"Expected 401, got {st_unauth}"

        st_stranger, _ = fetch_status(f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}", make_headers(STRANGER, "rbac-nonce-stranger-01"))
        assert st_stranger == 403, f"Expected 403, got {st_stranger}"

        st_buyer, body = fetch_status(f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}", make_headers(BUYER, "rbac-nonce-buyer-0001"))
        assert st_buyer == 200 and body == b"encrypted-genomic-payload", f"Expected 200, got {st_buyer}"
        print("GATEWAY_RBAC_OK")
    finally:
        srv.shutdown()
        srv.server_close()
`;
    const pyOut = execFileSync(resolvePythonBin(), ["-c", pyCheck], { encoding: "utf8", timeout: 30000 });
    expect(pyOut).to.include("GATEWAY_RBAC_OK");
  });
});
