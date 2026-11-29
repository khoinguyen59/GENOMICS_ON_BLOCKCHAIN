import { ethers } from "ethers";

/**
 * Group on-chain `RoyaltyPaid(uint256 indexed dataId, address indexed creator, uint256 indexed amount)`
 * events by both `dataId` (dataset-wide EIP-2981 volume) and `(dataId, receiver)` (exact per-wallet
 * royalty earnings across primary and secondary sales — ADD-01 / SC-13).
 *
 * @param {Array} events Ethers EventLog array or compatible mock log array.
 * @returns {{
 *   totalWeiByDataId: Map<number, bigint>,
 *   byDataIdAndReceiver: Map<string, bigint>,
 *   receiverMapByDataId: Map<number, Record<string, string>>
 * }}
 */
export function aggregateRoyaltyPaidEvents(events) {
  const totalWeiByDataId = new Map();
  const byDataIdAndReceiver = new Map();
  const receiverMapByDataId = new Map();

  if (!Array.isArray(events)) {
    return { totalWeiByDataId, byDataIdAndReceiver, receiverMapByDataId };
  }

  for (const ev of events) {
    const rawId = ev?.args?.dataId ?? ev?.args?.[0] ?? 0;
    const rawReceiver = ev?.args?.creator ?? ev?.args?.receiver ?? ev?.args?.[1] ?? "";
    const rawAmt = ev?.args?.amount ?? ev?.args?.[2] ?? 0n;

    const idNum = Number(rawId);
    if (!Number.isFinite(idNum) || idNum <= 0) continue;

    let amtWei = 0n;
    try {
      amtWei = BigInt(rawAmt);
    } catch {
      continue;
    }
    if (amtWei <= 0n) continue;

    totalWeiByDataId.set(idNum, (totalWeiByDataId.get(idNum) || 0n) + amtWei);

    const receiverStr = typeof rawReceiver === "string" ? rawReceiver.trim().toLowerCase() : "";
    if (/^0x[0-9a-f]{40}$/.test(receiverStr) && receiverStr !== ethers.ZeroAddress) {
      const compositeKey = `${idNum}:${receiverStr}`;
      const nextReceiverWei = (byDataIdAndReceiver.get(compositeKey) || 0n) + amtWei;
      byDataIdAndReceiver.set(compositeKey, nextReceiverWei);

      let perDatasetObj = receiverMapByDataId.get(idNum);
      if (!perDatasetObj) {
        perDatasetObj = {};
        receiverMapByDataId.set(idNum, perDatasetObj);
      }
      perDatasetObj[receiverStr] = nextReceiverWei.toString();
    }
  }

  return { totalWeiByDataId, byDataIdAndReceiver, receiverMapByDataId };
}

/**
 * Compute transparent wallet-specific vs dataset-wide EIP-2981 royalty figures for Vault display (ADD-01).
 * Ensures secondary NFT holder B is never falsely credited with original creator A's royalties,
 * while original creator A continues to see exact cumulative primary + secondary royalties after transfer.
 *
 * @param {object} dataset Hydrated catalog dataset item.
 * @param {string|null|undefined} connectedAccount Active wallet address.
 */
export function computeWalletDatasetRoyalty(dataset, connectedAccount) {
  const acctLower = typeof connectedAccount === "string" ? connectedAccount.trim().toLowerCase() : "";
  const ownerLower = typeof dataset?.owner === "string" ? dataset.owner.trim().toLowerCase() : "";
  const creatorLower =
    typeof dataset?.originalCreator === "string" ? dataset.originalCreator.trim().toLowerCase() : "";

  const isCurrentNftOwner = Boolean(acctLower && ownerLower && acctLower === ownerLower);
  const isOriginalCreator = Boolean(acctLower && creatorLower && acctLower === creatorLower);
  const royaltySyncError = dataset?.royaltySyncStatus === "error" || dataset?.accumulatedRoyalty === null;
  if (royaltySyncError) {
    return {
      royaltySyncStatus: "error",
      walletEarnedWei: null,
      walletEarnedGeno: null,
      datasetTotalRoyaltyGeno: null,
      isCurrentNftOwner,
      isOriginalCreator,
    };
  }

  let walletEarnedWei = 0n;
  if (acctLower && dataset?.royaltyWeiByReceiver && typeof dataset.royaltyWeiByReceiver === "object") {
    const rawWei = dataset.royaltyWeiByReceiver[acctLower];
    if (rawWei !== undefined && rawWei !== null) {
      try {
        walletEarnedWei = BigInt(rawWei);
      } catch {
        walletEarnedWei = 0n;
      }
    }
  }

  let walletEarnedGeno = 0;
  try {
    const parsed = Number(ethers.formatUnits(walletEarnedWei, 18));
    walletEarnedGeno = Number.isFinite(parsed) ? parsed : 0;
  } catch {
    walletEarnedGeno = 0;
  }

  const rawTotal = Number(dataset?.accumulatedRoyalty ?? 0);
  const datasetTotalRoyaltyGeno = Number.isFinite(rawTotal) ? rawTotal : 0;

  return {
    royaltySyncStatus: "ok",
    walletEarnedWei,
    walletEarnedGeno,
    datasetTotalRoyaltyGeno,
    isCurrentNftOwner,
    isOriginalCreator,
  };
}

/**
 * Partition datasets relevant to `connectedAccount` in the Sovereign Vault:
 * - `ownedDatasets`: datasets currently owned via GenomicNFT (`owner == account`) — full owner controls.
 * - `creatorRoyaltyDatasets`: datasets originally minted by `account` (or having paid royalty to `account`)
 *   whose NFT has been transferred to another owner — read-only creator royalty visibility in Vault.
 * - `vaultDatasets`: combined list (`ownedDatasets` followed by `creatorRoyaltyDatasets`).
 */
export function selectVaultDatasetsForAccount(datasets, connectedAccount) {
  const list = Array.isArray(datasets) ? datasets : [];
  const acctLower = typeof connectedAccount === "string" ? connectedAccount.trim().toLowerCase() : "";
  if (!acctLower) {
    return { ownedDatasets: [], creatorRoyaltyDatasets: [], vaultDatasets: [] };
  }

  const ownedDatasets = [];
  const creatorRoyaltyDatasets = [];

  for (const d of list) {
    if (!d || typeof d !== "object") continue;
    const ownerLower = typeof d.owner === "string" ? d.owner.trim().toLowerCase() : "";
    if (ownerLower === acctLower) {
      ownedDatasets.push(d);
      continue;
    }
    const creatorLower = typeof d.originalCreator === "string" ? d.originalCreator.trim().toLowerCase() : "";
    let hasReceivedRoyalty = false;
    if (d.royaltyWeiByReceiver && d.royaltyWeiByReceiver[acctLower]) {
      try {
        hasReceivedRoyalty = BigInt(d.royaltyWeiByReceiver[acctLower]) > 0n;
      } catch {
        hasReceivedRoyalty = false;
      }
    }
    if (creatorLower === acctLower || hasReceivedRoyalty) {
      creatorRoyaltyDatasets.push(d);
    }
  }

  return {
    ownedDatasets,
    creatorRoyaltyDatasets,
    vaultDatasets: [...ownedDatasets, ...creatorRoyaltyDatasets],
  };
}
