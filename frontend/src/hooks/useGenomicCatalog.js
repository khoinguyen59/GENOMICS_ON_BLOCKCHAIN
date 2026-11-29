import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { ethers } from "ethers";
import seedMetadata from "../contracts/seedMetadata.json";
import contractAddresses from "../contracts/contractAddresses.json";
import GenomicsRegistryABI from "../contracts/GenomicsRegistryABI.json";
import { retrieveFromIpfs, evictLocalIpfsContent, verifySummaryCidIntegrity } from "../../../ipfs/pinata_uploader.js";
import { queryFilterChunked, getDeploymentStartBlock } from "../services/datasetService";
import { sanitizeMetadataTree, executeSerializedTx, runWithConcurrency } from "../utils/asyncResilience";
import {
  asSafeString,
  asArray,
  asSafeNumber,
  extractPhenopacketBloodGroup,
  extractSafePhenopacketFields,
  resolveCatalogDisplayFields,
} from "../utils/phenopacketSafeParser";
import { aggregateRoyaltyPaidEvents } from "../utils/royaltyAccounting";

export {
  asSafeString,
  asArray,
  asSafeNumber,
  extractPhenopacketBloodGroup,
  extractSafePhenopacketFields,
  resolveCatalogDisplayFields,
};

const sanitizeMetaTree = sanitizeMetadataTree;

export function useGenomicCatalog({ account, getContracts, lang, chainEpoch = 0 }) {
  const [rawDatasets, setRawDatasets] = useState([]);
  const [catalogError, setCatalogError] = useState(null);
  const [rawPurchasedData, setRawPurchasedData] = useState([]);
  const [loadingChain, setLoadingChain] = useState(true);
  const [selectedAssetModal, setSelectedAssetModal] = useState(null);
  const fetchSeqRef = useRef(0);
  const latestAccountRef = useRef(account);
  latestAccountRef.current = account;
  const committedDecryptedBuffersRef = useRef(new Set());

  // Deterministic post-commit zeroing of any dropped decrypted Uint8Array buffers (immune to React 18 MessageChannel batching)
  useEffect(() => {
    const retained = new Set();
    for (const p of rawPurchasedData || []) {
      if (p?.decryptedContent instanceof Uint8Array) retained.add(p.decryptedContent);
      if (p?.decryptedPdfBytes instanceof Uint8Array) retained.add(p.decryptedPdfBytes);
    }
    for (const buf of committedDecryptedBuffersRef.current) {
      if (!retained.has(buf)) {
        buf.fill(0);
      }
    }
    committedDecryptedBuffersRef.current = retained;
  }, [rawPurchasedData]);

  useEffect(() => {
    return () => {
      for (const buf of committedDecryptedBuffersRef.current) {
        buf.fill(0);
      }
      committedDecryptedBuffersRef.current.clear();
    };
  }, []);

  const activeLang =
    lang === "en" || lang === "vi"
      ? lang
      : typeof window !== "undefined" && window.localStorage
        ? window.localStorage.getItem("geno_lang") || "vi"
        : "vi";

  const datasets = useMemo(
    () =>
      (rawDatasets || []).map((d) => ({
        ...d,
        registeredAt: d.rawRegisteredAtSec
          ? new Date(d.rawRegisteredAtSec * 1000).toLocaleDateString(activeLang === "vi" ? "vi-VN" : "en-US")
          : d.registeredAt || "",
      })),
    [rawDatasets, activeLang]
  );

  const activeAccountLower = account ? account.toLowerCase() : "";
  const purchasedData = useMemo(
    () =>
      (rawPurchasedData || [])
        .filter((p) => activeAccountLower && (!p.accountAddr || p.accountAddr === activeAccountLower))
        .map((p) => {
        const isOwner = Boolean(p.isOwner);
        const isEscrowPending = Boolean(p.isEscrowPending);
        const escrowInfo = p.escrowInfo;
        let expiryLabel = activeLang === "vi" ? "Vĩnh viễn (Chủ sở hữu)" : "Perpetual (Owner)";
        if (isEscrowPending && escrowInfo) {
          if (escrowInfo.isDisputed) {
            expiryLabel = activeLang === "vi" ? "Ký quỹ đang khiếu nại (Chờ Admin)" : "Escrow Disputed (Admin Review)";
          } else if (escrowInfo.capsuleDelivered) {
            expiryLabel = activeLang === "vi" ? "Khóa đã giao (Chờ xác nhận)" : "Capsule Delivered (Pending Release)";
          } else if (escrowInfo.canRefund) {
            expiryLabel = activeLang === "vi" ? "Hết hạn ký quỹ (Sẵn sàng hoàn tiền)" : "Escrow Expired (Refund Ready)";
          } else {
            expiryLabel = activeLang === "vi" ? "Ký quỹ chờ bàn giao" : "Escrow Pending Delivery";
          }
        } else if (!isOwner && p.grantExpiresAtSec) {
          const remDays = Math.max(0, Math.ceil((Number(p.grantExpiresAtSec) - Number(p.chainNowSec || Math.floor(Date.now() / 1000))) / 86400));
          expiryLabel =
            remDays > 0
              ? activeLang === "vi" ? `${remDays} ngày còn lại` : `${remDays} days left`
              : activeLang === "vi" ? "Hết hạn" : "Expired";
        } else if (!isOwner) {
          expiryLabel = activeLang === "vi" ? `${p.durationDays} ngày` : `${p.durationDays} days`;
        }
        return {
          ...p,
          registeredAt: p.rawRegisteredAtSec
            ? new Date(p.rawRegisteredAtSec * 1000).toLocaleDateString(activeLang === "vi" ? "vi-VN" : "en-US")
            : p.registeredAt || "",
          purchasedAt: isOwner
            ? activeLang === "vi" ? "Chủ Dữ Liệu" : "Data Owner"
            : isEscrowPending
              ? activeLang === "vi" ? "Ký Quỹ Đang Bật" : "Escrow Active"
              : activeLang === "vi" ? "Đang Hoạt Động" : "Active",
          expiresAt: expiryLabel,
          expiryLabel,
        };
      }),
    [rawPurchasedData, activeLang, activeAccountLower]
  );

  const fetchOnChainDatasets = useCallback(async (currentAccount) => {
    const requestedAccount = currentAccount !== undefined ? currentAccount : latestAccountRef.current;
    // Drop stale refreshes triggered for a previously connected wallet after an account switch
    if (
      currentAccount !== undefined &&
      requestedAccount &&
      latestAccountRef.current &&
      requestedAccount.toLowerCase() !== latestAccountRef.current.toLowerCase()
    ) {
      return;
    }
    const mySeq = ++fetchSeqRef.current;
    setLoadingChain(true);
    setCatalogError(null);
    try {
      const contracts = await getContracts();
      if (!contracts || fetchSeqRef.current !== mySeq) return;
      const activeProvider = contracts.registry.runner?.provider || contracts.registry.runner;
      let chainNowSec = Math.floor(Date.now() / 1000);
      try {
        const latestBlock = await activeProvider?.getBlock?.("latest");
        if (latestBlock?.timestamp !== undefined && latestBlock?.timestamp !== null) {
          chainNowSec = Number(latestBlock.timestamp);
        }
      } catch {}
      // Query exact on-chain EIP-2981 RoyaltyPaid events once per sync, grouped by both dataId and (dataId, receiver) (ADD-01 / SC-13)
      let royaltyWeiByDataId = new Map();
      let royaltyReceiversByDataId = new Map();
      let royaltySyncStatus = "ok";
      try {
        if (contracts.registry?.filters?.RoyaltyPaid) {
          const royaltyEvents = await queryFilterChunked(
            contracts.registry,
            contracts.registry.filters.RoyaltyPaid(),
            getDeploymentStartBlock(),
            "latest"
          );
          const aggregated = aggregateRoyaltyPaidEvents(royaltyEvents);
          royaltyWeiByDataId = aggregated.totalWeiByDataId;
          royaltyReceiversByDataId = aggregated.receiverMapByDataId;
        }
      } catch (royaltyErr) {
        royaltySyncStatus = "error";
        console.warn("ADD-01: Failed to sync on-chain RoyaltyPaid events:", royaltyErr);
      }
      if (fetchSeqRef.current !== mySeq) return;
      let items;
      if (typeof contracts.registry.getDataItemsPaginated === "function") {
        const pageSize = 100;
        const collected = [];
        let offset = 0;
        let total = Infinity;
        while (offset < total) {
          const [pageItems, totalCount] = await contracts.registry.getDataItemsPaginated(offset, pageSize);
          total = Number(totalCount || 0n);
          if (!pageItems || pageItems.length === 0) break;
          collected.push(...pageItems);
          offset += pageItems.length;
        }
        items = collected;
      } else {
        items = await contracts.registry.getAllDataItems();
      }
      const mapped = await runWithConcurrency(items, async (raw) => {
        const dId = asSafeNumber(raw?.dataId, 0);
        const tId = asSafeNumber(raw?.tokenId, dId);
        const statusNum = asSafeNumber(raw?.status, 0);
        const statusStr = statusNum === 0 ? "Active" : statusNum === 1 ? "Paused" : "Revoked";
        const dynamicOwner = asSafeString(raw?.currentOwner);
        try {
          const priceWeiStr = raw.price.toString();
          const priceFormatted = ethers.formatUnits(raw.price, 18);
          const priceFmt = asSafeNumber(priceFormatted, 0);
          const durationDay = asSafeNumber(raw.accessDuration, 0) / 86400;
          const accessCount = asSafeNumber(raw.accessCount, 0);
          const seedMatch = seedMetadata?.seeds?.find(
            (s) =>
              s.rawDataHash &&
              asSafeString(s.rawDataHash).toLowerCase() === asSafeString(raw.rawDataHash).toLowerCase() &&
              s.metadataCid === raw.metadataCid
          );
          // PRIV-01 / F-01: Never backfill sensitive individual clinical traits from PRESET_CATALOG before purchase/decryption!
          const p = null;
          let originalCreator = dynamicOwner;
          let royaltyBps = 1000;
          let onChainSummaryHash = null;
          let onChainMetadataHash = null;
          let reuseCount = 0;
          let blindTagCount = 0;
          let reuseFeeGeno = 0;
          try {
            const [nftRec, royaltyInfoRes, artifactHashes, rawReuseCnt, rawTagCnt, rawReuseFee] = await Promise.all([
              contracts.nft.getGenomicRecord(tId).catch(() => null),
              contracts.nft.royaltyInfo(tId, 10000n).catch(() => null),
              contracts.registry.getArtifactHashes(dId).catch(() => null),
              contracts.registry.datasetReuseCount(dId).catch(() => 0n),
              contracts.registry.datasetBlindTagCount(dId).catch(() => 0n),
              contracts.registry.quoteReuseFee(dId).catch(() => 0n)
            ]);
            if (nftRec?.originalCreator) originalCreator = asSafeString(nftRec.originalCreator, dynamicOwner);
            if (royaltyInfoRes && royaltyInfoRes[1] !== undefined) royaltyBps = asSafeNumber(royaltyInfoRes[1], 1000);
            if (artifactHashes) {
              if (artifactHashes[1] && artifactHashes[1] !== ethers.ZeroHash) onChainSummaryHash = artifactHashes[1];
              if (artifactHashes[2] && artifactHashes[2] !== ethers.ZeroHash) onChainMetadataHash = artifactHashes[2];
            }
            reuseCount = asSafeNumber(rawReuseCnt, 0);
            blindTagCount = asSafeNumber(rawTagCnt, 0);
            reuseFeeGeno = asSafeNumber(ethers.formatUnits(rawReuseFee || 0n, 18), 0);
          } catch {}

          const resolvedMetadataHash = onChainMetadataHash || seedMatch?.metadataHash || null;
          const hasAnchorHash = Boolean(resolvedMetadataHash && resolvedMetadataHash !== ethers.ZeroHash);
          let ipfsMeta = null;
          let metadataVerificationStatus = hasAnchorHash ? "unverified" : "unanchored";
          let metadataSource = "unavailable";
          if (raw.metadataCid) {
            try {
              const bytes = await retrieveFromIpfs(raw.metadataCid, undefined, {
                fastCatalog: true,
                expectedSha256: hasAnchorHash ? resolvedMetadataHash : null,
                verifyCid: !hasAnchorHash,
              });
              if (bytes?.length) {
                if (hasAnchorHash) {
                  const computedHash = ethers.sha256(bytes);
                  if (computedHash.toLowerCase() !== resolvedMetadataHash.toLowerCase()) {
                    metadataVerificationStatus = "tampered";
                    evictLocalIpfsContent(raw.metadataCid);
                    throw new Error(`Cryptographic tamper detected: Metadata CID ${raw.metadataCid} hash mismatch`);
                  }
                  metadataVerificationStatus = "verified";
                } else {
                  try {
                    await verifySummaryCidIntegrity(raw.metadataCid, bytes);
                  } catch (cidErr) {
                    metadataVerificationStatus = "tampered";
                    evictLocalIpfsContent(raw.metadataCid);
                    throw cidErr;
                  }
                  metadataVerificationStatus = "unanchored";
                }
                const parsedRaw = JSON.parse(new TextDecoder().decode(bytes));
                if (parsedRaw && typeof parsedRaw === "object" && !Array.isArray(parsedRaw)) {
                  ipfsMeta = sanitizeMetaTree(parsedRaw);
                  metadataSource = "live_ipfs";
                } else {
                  metadataVerificationStatus = "malformed";
                }
              } else {
                metadataVerificationStatus = "ipfs_unreachable";
                metadataSource = seedMatch ? "offline_fallback" : "unavailable";
              }
            } catch (e) {
              if (e?.tampered === true || /Cryptographic tamper detected/i.test(String(e?.message || ""))) {
                metadataVerificationStatus = "tampered";
                evictLocalIpfsContent(raw.metadataCid);
              } else if (metadataVerificationStatus !== "tampered") {
                if (e instanceof SyntaxError) {
                  metadataVerificationStatus = "malformed";
                } else {
                  metadataVerificationStatus = "ipfs_unreachable";
                  metadataSource = seedMatch ? "offline_fallback" : "unavailable";
                }
              }
              // C-04a: Never suppress IPFS fetch or verification failure warnings
              console.warn(`Failed to fetch or verify IPFS metadata for dataset #${dId}:`, e);
            }
          }
          const metadataTampered = metadataVerificationStatus === "tampered";
          const metadataMalformed = metadataVerificationStatus === "malformed";
          const allowStaticFallback = !metadataTampered && !metadataMalformed;
          const fallbackSeed = allowStaticFallback ? seedMatch : null;
          const fallbackPreset = allowStaticFallback ? p : null;
          const extracted = extractSafePhenopacketFields({
            ipfsMeta,
            raw,
            seedMatch: fallbackSeed,
            preset: fallbackPreset,
            dId,
          });
          const resolvedSummaryHash = onChainSummaryHash || extracted.extractedSummaryHash;
          const artifactHashCount = [raw.rawDataHash, resolvedSummaryHash, resolvedMetadataHash]
            .filter((h) => h && h !== ethers.ZeroHash).length;

          const staticBioSeed = ipfsMeta ? null : fallbackSeed;
          const staticBioPreset = ipfsMeta ? null : fallbackPreset;
          const displayFields = resolveCatalogDisplayFields({
            ipfsMeta,
            extracted,
            fallbackSeed,
            fallbackPreset,
            dId,
          });

          return {
            dataId: dId, tokenId: tId, owner: dynamicOwner, originalCreator, metadataTampered, metadataVerificationStatus, metadataSource,
            ...displayFields,
            gene: extracted.geneInfo, geneSymbol: extracted.geneSym, chromosome: extracted.chrom, pos: extracted.posVal,
            rsId: extracted.cleanRsId,
            clinicalSignificance: extracted.sig, consequence: extracted.cons, zygosity: extracted.zyg, assembly: extracted.refAssembly, format: extracted.dataFormat, platform: extracted.seqPlatform,
            hpoTerm: extracted.firstPhenoLabel || asSafeString(staticBioPreset?.variantClass) || asSafeString(staticBioSeed?.hpoTerm) || "N/A",
            region: extracted.hancestroLabel || extracted.subjectAncestry || asSafeString(staticBioPreset?.ancestryRegion) || asSafeString(staticBioSeed?.region) || "N/A",
            ancestry: extracted.hancestroLabel || extracted.subjectAncestry || asSafeString(staticBioSeed?.ancestry) || asSafeString(staticBioPreset?.ancestryRegion) || "N/A",
            clinvarId: (extracted.cleanRsId && extracted.cleanRsId !== "N/A" ? `dbSNP:${extracted.cleanRsId}` : "") || asSafeString(staticBioSeed?.clinvarId) || "N/A",
            bloodGroup: extracted.bloodGrp, bloodType: extracted.bloodGrp,
            price: priceFmt, priceWei: priceWeiStr, priceFormatted, durationDays: durationDay, accessDurationSec: asSafeNumber(raw.accessDuration, durationDay * 86400), accessCount,
            royaltySyncStatus,
            accumulatedRoyalty:
              royaltySyncStatus === "error"
                ? null
                : asSafeNumber(ethers.formatUnits(royaltyWeiByDataId.get(dId) || 0n, 18), 0),
            royaltyWeiByReceiver: royaltySyncStatus === "error" ? null : (royaltyReceiversByDataId.get(dId) || {}),
            royaltyBps, status: statusStr, statusNum,
            rawCid: asSafeString(raw.rawCiphertextCid), summaryCid: asSafeString(raw.summaryCiphertextCid), metadataCid: asSafeString(raw.metadataCid),
            rawDataHash: asSafeString(raw.rawDataHash), summaryDataHash: resolvedSummaryHash,
            metadataHash: resolvedMetadataHash, artifactHashCount,
            reuseCount, blindTagCount, reuseFeeGeno,
            rawRegisteredAtSec: asSafeNumber(raw.registeredAt, 0),
            registeredAt: new Date(asSafeNumber(raw.registeredAt, 0) * 1000).toLocaleDateString()
          };
        } catch (itemErr) {
          // H-02 / C-04b: Isolate per-dataset malformed payload errors with honest neutral defaults (zero fabricated biology)
          console.warn(`Catalog item #${dId} degraded due to malformed metadata:`, itemErr);
          const safePriceWei = raw?.price !== undefined && raw?.price !== null ? String(raw.price) : "0";
          let safePriceFmt = 0;
          try { safePriceFmt = asSafeNumber(ethers.formatUnits(raw?.price || 0n, 18), 0); } catch {}
          return {
            dataId: dId, tokenId: tId, owner: dynamicOwner, originalCreator: dynamicOwner,
            metadataTampered: false, metadataVerificationStatus: "malformed", metadataSource: "unavailable",
            disease: `Molecular Genomic Cohort #${dId}`,
            titleVi: `Mẫu Hệ Gen Phân Tử #${dId}`,
            titleEn: `Molecular Genomic Cohort #${dId}`,
            traitVi: `Đặc Tính Hệ Gen #${dId}`,
            traitEn: `Genomic Trait #${dId}`,
            category: "UNSPECIFIED", categoryVi: "Mẫu Di Truyền On-Chain", categoryEn: "On-Chain Cohort",
            gene: "UNSPECIFIED", geneSymbol: "UNSPECIFIED", chromosome: "UNSPECIFIED", pos: 0,
            rsId: "N/A",
            clinicalSignificance: "UNSPECIFIED", consequence: "UNSPECIFIED",
            zygosity: "UNSPECIFIED", assembly: "UNSPECIFIED", format: "UNSPECIFIED", platform: "UNSPECIFIED",
            hpoTerm: "N/A", region: "N/A",
            ancestry: "N/A", clinvarId: "N/A",
            bloodGroup: "N/A", bloodType: "N/A",
            price: safePriceFmt, priceWei: safePriceWei, priceFormatted: String(safePriceFmt),
            durationDays: asSafeNumber(raw?.accessDuration, 0) / 86400,
            accessDurationSec: asSafeNumber(raw?.accessDuration, 0),
            accessCount: asSafeNumber(raw?.accessCount, 0),
            royaltySyncStatus,
            accumulatedRoyalty:
              royaltySyncStatus === "error"
                ? null
                : asSafeNumber(ethers.formatUnits(royaltyWeiByDataId.get(dId) || 0n, 18), 0),
            royaltyWeiByReceiver: royaltySyncStatus === "error" ? null : (royaltyReceiversByDataId.get(dId) || {}),
            royaltyBps: 1000, status: statusStr, statusNum,
            rawCid: asSafeString(raw?.rawCiphertextCid), summaryCid: asSafeString(raw?.summaryCiphertextCid),
            metadataCid: asSafeString(raw?.metadataCid), rawDataHash: asSafeString(raw?.rawDataHash),
            summaryDataHash: null, metadataHash: null, artifactHashCount: raw?.rawDataHash ? 1 : 0,
            reuseCount: 0, blindTagCount: 0, reuseFeeGeno: 0,
            rawRegisteredAtSec: asSafeNumber(raw?.registeredAt, 0),
            registeredAt: new Date(asSafeNumber(raw?.registeredAt, 0) * 1000).toLocaleDateString()
          };
        }
      }, 6);
      if (fetchSeqRef.current !== mySeq) return;
      setRawDatasets(mapped);

      const effectiveAccount = latestAccountRef.current;
      if (effectiveAccount) {
        if (
          requestedAccount &&
          effectiveAccount.toLowerCase() !== requestedAccount.toLowerCase()
        ) {
          return;
        }
        const accessChecks = await runWithConcurrency(mapped, async (d) => {
          const isOwner = d.owner.toLowerCase() === effectiveAccount.toLowerCase();
          let hasAccess = false, grantData = null, escrowInfo = null;
          try {
            hasAccess = await contracts.registry.hasActiveAccess(d.dataId, effectiveAccount);
            if (hasAccess) grantData = await contracts.registry.accessGrants(d.dataId, effectiveAccount);
          } catch {}
          if (!isOwner) {
            try {
              const dep = await contracts.registry.escrowDeposits(d.dataId, effectiveAccount);
              if (dep && dep.amount > 0n) {
                const [isDisputed, isManual, rawDisputedAt, rawLockDeadline] = await Promise.all([
                  contracts.registry.escrowDisputed(d.dataId, effectiveAccount).catch(() => false),
                  contracts.registry.manualEscrowRelease(d.dataId, effectiveAccount).catch(() => false),
                  contracts.registry.escrowDisputedAt
                    ? contracts.registry.escrowDisputedAt(d.dataId, effectiveAccount).catch(() => 0n)
                    : Promise.resolve(0n),
                  contracts.registry.getEscrowLockDeadline
                    ? contracts.registry.getEscrowLockDeadline(d.dataId, effectiveAccount).catch(() => null)
                    : Promise.resolve(null)
                ]);
                const depTime = Number(dep.depositTime), disputeWin = Number(dep.disputeWindow);
                const deliveryDeadline = depTime + disputeWin;
                const fallbackLockDeadline = isManual
                  ? deliveryDeadline + 7 * 86400
                  : deliveryDeadline;
                const lockDeadline =
                  rawLockDeadline !== null && rawLockDeadline !== undefined && BigInt(rawLockDeadline) > 0n
                    ? Number(rawLockDeadline)
                    : fallbackLockDeadline;
                const capsuleDelivered = Boolean(dep.capsuleDelivered);
                const isDisp = Boolean(isDisputed);
                const disputedAt = Number(rawDisputedAt || 0n);
                const disputeTimeoutAt = disputedAt > 0 ? disputedAt + 30 * 86400 : 0;
                const canClaimDisputeTimeout = Boolean(
                  !dep.released && !dep.refunded && isDisp && disputedAt > 0 && chainNowSec >= disputeTimeoutAt
                );
                const isInactive = d.statusNum !== 0;
                let canRefund = !dep.released && !dep.refunded && !isDisp && (
                  capsuleDelivered
                    ? (
                        d.statusNum === 2 ||
                        (d.statusNum === 1 && chainNowSec < lockDeadline)
                      )
                    : (isInactive || chainNowSec >= deliveryDeadline)
                );
                if (
                  canRefund &&
                  capsuleDelivered &&
                  (d.statusNum === 1 || d.statusNum === 2) &&
                  contracts.registry.claimEscrowRefund?.staticCall
                ) {
                  try {
                    const roRegistry = contracts.provider
                      ? contracts.registry.connect(contracts.provider)
                      : contracts.registry;
                    await roRegistry.claimEscrowRefund.staticCall(d.dataId, { from: effectiveAccount });
                  } catch {
                    canRefund = false;
                  }
                }
                const canDispute = !dep.released && !dep.refunded && capsuleDelivered && !isDisp && chainNowSec < lockDeadline;
                escrowInfo = {
                  amount: Number(ethers.formatUnits(dep.amount, 18)), depositTime: depTime, disputeWindow: disputeWin,
                  deadline: capsuleDelivered ? lockDeadline : deliveryDeadline,
                  deliveryDeadline, lockDeadline,
                  disputedAt, disputeTimeoutAt, canClaimDisputeTimeout,
                  released: Boolean(dep.released), refunded: Boolean(dep.refunded), capsuleDelivered,
                  isDisputed: isDisp, isManual: Boolean(isManual), isPending: !dep.released && !dep.refunded, canRefund, canDispute
                };
              }
            } catch {}
          }
          return { d, isOwner, hasAccess, grantData, escrowInfo };
        }, 6);

        if (fetchSeqRef.current !== mySeq) return;

        const purchasedList = [];
        for (const item of accessChecks) {
          const { d, isOwner, hasAccess, grantData, escrowInfo } = item;
          if (hasAccess || isOwner || escrowInfo?.isPending) {
            const isEscrowPending = Boolean(!isOwner && escrowInfo?.isPending);
            purchasedList.push({
              ...d,
              accountAddr: effectiveAccount.toLowerCase(),
              grantExpiresAtSec: grantData?.expiresAt ? Number(grantData.expiresAt) : null,
              chainNowSec,
              escrowInfo,
              isEscrowPending,
              capsuleDelivered: Boolean(escrowInfo?.capsuleDelivered),
              hasActiveAccess: hasAccess,
              isOwner,
              decryptedContent: null,
              decryptedPdfBytes: null,
              phenopacketJson: null,
              partialWarning: null
            });
          }
        }

        setRawPurchasedData((prev) => {
          const prevList = prev || [];
          const prevMap = new Map(prevList.map((p) => [`${p.accountAddr || ""}:${p.dataId}`, p]));
          return purchasedList.map((n) => {
            const key = `${n.accountAddr || ""}:${n.dataId}`;
            const p = prevMap.get(key);
            if (
              p?.decryptedContent &&
              (n.status === "Active" || (n.isOwner && n.status === "Paused")) &&
              !n.escrowInfo?.isDisputed
            ) {
              const unlockedOverrides = p.clinicalPhenopacketUnlocked
                ? {
                    clinicalPhenopacketUnlocked: true,
                    gene: p.gene,
                    geneSymbol: p.geneSymbol,
                    chromosome: p.chromosome,
                    pos: p.pos,
                    rsId: p.rsId,
                    clinicalSignificance: p.clinicalSignificance,
                    consequence: p.consequence,
                    zygosity: p.zygosity,
                    assembly: p.assembly,
                    hpoTerm: p.hpoTerm,
                    region: p.region,
                    ancestry: p.ancestry,
                    clinvarId: p.clinvarId,
                    bloodGroup: p.bloodGroup,
                    bloodType: p.bloodType,
                    disease: p.disease,
                    titleVi: p.titleVi,
                    titleEn: p.titleEn,
                    traitVi: p.traitVi,
                    traitEn: p.traitEn,
                    category: p.category,
                    categoryVi: p.categoryVi,
                    categoryEn: p.categoryEn,
                  }
                : {};
              return {
                ...n,
                ...unlockedOverrides,
                decryptedContent: p.decryptedContent,
                decryptedPdfBytes: p.decryptedPdfBytes,
                phenopacketJson: p.phenopacketJson,
                partialWarning: p.partialWarning ?? null
              };
            }
            return n;
          });
        });
      } else {
        setRawPurchasedData([]);
      }
    } catch (err) {
      if (fetchSeqRef.current !== mySeq) return;
      console.warn("Dataset sync warning:", err.message);
      setCatalogError(err.message);
      setRawDatasets([]);
      setRawPurchasedData([]);
    } finally {
      if (fetchSeqRef.current === mySeq) {
        setLoadingChain(false);
      }
    }
  }, [getContracts]);

  // MED-02 / F79: Immediately purge previous wallet's purchased/decrypted buffers on wallet or chain change before RPC resolves
  useEffect(() => {
    setRawPurchasedData([]);
    fetchOnChainDatasets(account);
  }, [fetchOnChainDatasets, account, chainEpoch]);

  const confirmCapsuleAndReleaseEscrow = useCallback(
    async (dataId) => {
      return executeSerializedTx(account, async () => {
        const { registry } = await getContracts();
        const tx = await registry.confirmCapsuleAndReleaseEscrow(dataId);
        await tx.wait();
        await fetchOnChainDatasets(account);
        return tx;
      });
    },
    [getContracts, fetchOnChainDatasets, account]
  );

  const disputeCapsule = useCallback(
    async (dataId) => {
      return executeSerializedTx(account, async () => {
        const { registry } = await getContracts();
        const tx = await registry.disputeCapsule(dataId);
        await tx.wait();
        await fetchOnChainDatasets(account);
        return tx;
      });
    },
    [getContracts, fetchOnChainDatasets, account]
  );

  const setManualEscrowRelease = useCallback(
    async (dataId, manual) => {
      return executeSerializedTx(account, async () => {
        const { registry } = await getContracts();
        const tx = await registry.setManualEscrowRelease(dataId, manual);
        await tx.wait();
        await fetchOnChainDatasets(account);
        return tx;
      });
    },
    [getContracts, fetchOnChainDatasets, account]
  );

  const releaseEscrow = useCallback(
    async (dataId, buyer) => {
      return executeSerializedTx(account, async () => {
        const { registry } = await getContracts();
        const tx = await registry.releaseEscrow(dataId, buyer || account);
        await tx.wait();
        await fetchOnChainDatasets(account);
        return tx;
      });
    },
    [getContracts, fetchOnChainDatasets, account]
  );

  const claimDisputeTimeoutRefund = useCallback(
    async (dataId) => {
      return executeSerializedTx(account, async () => {
        const { registry } = await getContracts();
        const tx = await registry.claimDisputeTimeoutRefund(dataId);
        await tx.wait();
        await fetchOnChainDatasets(account);
        return tx;
      });
    },
    [getContracts, fetchOnChainDatasets, account]
  );

  const syncedSelectedAssetModal = useMemo(() => {
    if (!selectedAssetModal) return null;
    return datasets.find((d) => d.dataId === selectedAssetModal.dataId) || selectedAssetModal;
  }, [selectedAssetModal, datasets]);

  const ipfsUnreachableCount = useMemo(
    () => (datasets || []).filter((d) => d?.metadataVerificationStatus === "ipfs_unreachable").length,
    [datasets]
  );
  const ipfsDegraded = ipfsUnreachableCount > 0;

  return {
    datasets, setDatasets: setRawDatasets,
    catalogError,
    ipfsDegraded,
    ipfsUnreachableCount,
    purchasedData, setPurchasedData: setRawPurchasedData,
    loadingChain, fetchOnChainDatasets,
    selectedAssetModal: syncedSelectedAssetModal, setSelectedAssetModal,
    confirmCapsuleAndReleaseEscrow,
    disputeCapsule,
    setManualEscrowRelease,
    releaseEscrow,
    claimDisputeTimeoutRefund
  };
}

export async function confirmCapsuleAndReleaseEscrow(registryOrSigner, dataId) {
  if (!registryOrSigner) throw new Error("Registry contract or signer required.");
  const registry = registryOrSigner.confirmCapsuleAndReleaseEscrow
    ? registryOrSigner
    : new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, registryOrSigner);
  const tx = await registry.confirmCapsuleAndReleaseEscrow(dataId);
  await tx.wait();
  return tx;
}

export async function disputeCapsule(registryOrSigner, dataId) {
  if (!registryOrSigner) throw new Error("Registry contract or signer required.");
  const registry = registryOrSigner.disputeCapsule
    ? registryOrSigner
    : new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, registryOrSigner);
  const tx = await registry.disputeCapsule(dataId);
  await tx.wait();
  return tx;
}

export async function setManualEscrowRelease(registryOrSigner, dataId, manual) {
  if (!registryOrSigner) throw new Error("Registry contract or signer required.");
  const registry = registryOrSigner.setManualEscrowRelease
    ? registryOrSigner
    : new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, registryOrSigner);
  const tx = await registry.setManualEscrowRelease(dataId, manual);
  await tx.wait();
  return tx;
}

export async function releaseEscrow(registryOrSigner, dataId, buyer) {
  if (!registryOrSigner) throw new Error("Registry contract or signer required.");
  const registry = registryOrSigner.releaseEscrow
    ? registryOrSigner
    : new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, registryOrSigner);
  const tx = await registry.releaseEscrow(dataId, buyer);
  await tx.wait();
  return tx;
}