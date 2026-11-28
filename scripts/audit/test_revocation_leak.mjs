import { expect } from "chai";
import hre from "hardhat";
import {
  encryptGenomicData,
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  decryptKeyCapsule,
} from "../../crypto/client_crypto.js";

function extractRevertData(err) {
  if (!err || typeof err !== "object") return null;
  const candidates = [
    err.data,
    err?.error?.data,
    err?.info?.error?.data,
    err?.cause?.data,
  ];
  for (const cand of candidates) {
    if (typeof cand === "string" && /^0x[0-9a-fA-F]{8,}$/.test(cand)) {
      return cand;
    }
    if (cand && typeof cand === "object" && typeof cand.data === "string" && /^0x[0-9a-fA-F]{8,}$/.test(cand.data)) {
      return cand.data;
    }
  }
  const msg = String(err.shortMessage || err.message || "");
  const customMatch = msg.match(/custom error '([A-Za-z0-9_]+)\(/);
  if (customMatch) {
    return { errorName: customMatch[1] };
  }
  return null;
}

function assertDataNotActiveError(err, registryInterface, contextLabel) {
  const expectedSelector = registryInterface.getError("DataNotActive").selector.toLowerCase();
  const extracted = extractRevertData(err);
  if (typeof extracted === "string") {
    const actualSelector = extracted.slice(0, 10).toLowerCase();
    if (actualSelector !== expectedSelector) {
      let decodedName = actualSelector;
      try {
        const parsed = registryInterface.parseError(extracted);
        if (parsed?.name) decodedName = `${parsed.name} (${actualSelector})`;
      } catch {
        // keep hex selector
      }
      throw new Error(
        `FAIL [${contextLabel}]: Expected DataNotActive() (${expectedSelector}), got ${decodedName}`
      );
    }
    return;
  }
  if (extracted && extracted.errorName === "DataNotActive") {
    return;
  }
  throw new Error(
    `FAIL [${contextLabel}]: Expected custom error DataNotActive(), got non-matching error: ${err?.message || err}`
  );
}

async function run() {
  console.log("=== ADVERSARIAL TEST 2: REVOKED STATUS VS GET TRANSFORMED CAPSULE ===");
  const { ethers } = await hre.network.create();
  const [owner, researcher] = await ethers.getSigners();

  const GenomicToken = await ethers.getContractFactory("GenomicToken");
  const token = await GenomicToken.deploy(owner.address);
  await token.waitForDeployment();

  const GenomicNFT = await ethers.getContractFactory("GenomicNFT");
  const nft = await GenomicNFT.deploy(owner.address, 1000);
  await nft.waitForDeployment();

  const GenomicsRegistry = await ethers.getContractFactory("GenomicsRegistry");
  const registry = await GenomicsRegistry.deploy(token.target, nft.target, owner.address);
  await registry.waitForDeployment();
  await (await nft.setRegistryContract(registry.target)).wait();

  const encSample = await encryptGenomicData("chr12\t111803962\trs671\tG\tA\t99\tPASS\tGENE=ALDH2");
  const price = ethers.parseUnits("100", 18);
  await (
    await registry.registerGenomicData(
      encSample.rawDataHash,
      "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
      "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx",
      "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ",
      "ipfs://QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ",
      price,
      86400,
      1000
    )
  ).wait();

  // Step 1: Buyer registers authentic RSA-OAEP-2048 public key
  const buyerKeyPair = await generateAsymmetricKeyPair(false);
  const buyerPubJwk = await exportPublicKey(buyerKeyPair.publicKey);
  await (await registry.connect(researcher).registerResearcherPublicKey(buyerPubJwk)).wait();
  expect(await registry.researcherPublicKeys(researcher.address)).to.equal(buyerPubJwk);

  // Step 2: Buyer purchases access via grantAccess(uint256, uint256)
  await (await token.faucet(researcher.address)).wait();
  await (await token.connect(researcher).approve(registry.target, price)).wait();
  await (await registry.connect(researcher)["grantAccess(uint256,uint256)"](1n, price)).wait();
  expect(await registry.hasActiveAccess(1n, researcher.address)).to.equal(true);

  // Step 3: Owner delivers authentic RSA-OAEP capsule; buyer reads and unwraps it BEFORE revocation
  const validCapsule = await packageKeyCapsule(
    encSample.keyHex,
    buyerPubJwk,
    researcher.address,
    owner.address
  );
  await (await registry.storeTransformedCapsule(1n, researcher.address, validCapsule)).wait();

  const preRevokeCapsule = await registry
    .connect(researcher)
    .getTransformedCapsule.staticCall(1n, { from: researcher.address });
  expect(preRevokeCapsule).to.equal(validCapsule);
  const unwrapped = await decryptKeyCapsule(preRevokeCapsule, buyerKeyPair.privateKey);
  expect(unwrapped.keyHex).to.equal(encSample.keyHex);
  console.log("Step 1-3 OK: Buyer registered pubkey, purchased access, and unwrapped capsule pre-revocation.");

  // Step 4: Owner revokes dataset #1 (status == 2 == Revoked) and confirms active access is terminated
  await (await registry.updateDataStatus(1n, 2)).wait();
  const postRevokeItem = await registry.getGenomicData(1n);
  expect(postRevokeItem.status).to.equal(2n);
  const hasAccess = await registry.hasActiveAccess(1n, researcher.address);
  expect(hasAccess).to.equal(false);
  console.log("Step 4 OK: Dataset #1 status is Revoked (2) and hasActiveAccess == false.");

  // Step 5: Same buyer calls getTransformedCapsule & buyerCapsules -> MUST revert specifically with DataNotActive()
  let postRevokeReverted = false;
  try {
    const leaked = await registry
      .connect(researcher)
      .getTransformedCapsule.staticCall(1n, { from: researcher.address });
    throw new Error(`FAIL: Revoked dataset leaked capsule via getTransformedCapsule: ${leaked.slice(0, 32)}...`);
  } catch (err) {
    if (String(err?.message || "").startsWith("FAIL:")) throw err;
    assertDataNotActiveError(err, registry.interface, "getTransformedCapsule");
    postRevokeReverted = true;
  }
  expect(postRevokeReverted).to.equal(true);

  let buyerCapsulesReverted = false;
  try {
    await registry.connect(researcher).buyerCapsules.staticCall(1n, researcher.address);
    throw new Error("FAIL: Revoked dataset leaked capsule via buyerCapsules!");
  } catch (err) {
    if (String(err?.message || "").startsWith("FAIL:")) throw err;
    assertDataNotActiveError(err, registry.interface, "buyerCapsules");
    buyerCapsulesReverted = true;
  }
  expect(buyerCapsulesReverted).to.equal(true);
  console.log("PASS: Revocation lifecycle verified end-to-end with strict DataNotActive() custom error.");
}

run()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
