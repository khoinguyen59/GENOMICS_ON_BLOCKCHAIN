/**
 * @file catalogMetrics.js
 * @description Pure marketplace catalog metrics & truthful dataset attribution helpers (ADD-03c, ADD-03e, FE-06).
 */

/**
 * Compute catalog floor price strictly across `Active` listings.
 * Returns `null` when no `Active` listing with a finite non-negative price exists.
 * @param {Array<object>} datasets
 * @returns {number|null}
 */
export function computeCatalogFloorPrice(datasets) {
  if (!Array.isArray(datasets) || datasets.length === 0) return null;
  let minPrice = Infinity;
  let foundActive = false;
  for (const ds of datasets) {
    if (!ds || typeof ds !== "object") continue;
    if (String(ds.status || "").trim() !== "Active") continue;
    const rawPrice = ds.price ?? ds.priceGeno;
    if (rawPrice === null || rawPrice === undefined || String(rawPrice).trim() === "") continue;
    const numericPrice = Number(rawPrice);
    if (Number.isFinite(numericPrice) && numericPrice >= 0) {
      foundActive = true;
      if (numericPrice < minPrice) {
        minPrice = numericPrice;
      }
    }
  }
  return foundActive ? minPrice : null;
}

/**
 * Format floor price for UI display ("50 $GENO" or "N/A").
 * @param {number|null} floorPrice
 * @returns {string}
 */
export function formatCatalogFloorPrice(floorPrice) {
  if (floorPrice === null || floorPrice === undefined || !Number.isFinite(Number(floorPrice))) {
    return "N/A";
  }
  return `${Number(floorPrice).toLocaleString()} $GENO`;
}

/**
 * Resolve truthful dataset lab/provider attribution WITHOUT fabricating consortium names from gene symbols (ADD-03e).
 * @param {object} dataset
 * @param {"vi"|"en"} [lang="vi"]
 * @returns {string}
 */
export function resolveDatasetAttribution(dataset, lang = "vi") {
  const isVi = String(lang || "vi").trim().toLowerCase() === "vi";
  if (dataset && typeof dataset === "object") {
    const explicitCandidates = [
      dataset.labName,
      dataset.organization,
      dataset.institution,
      dataset.consortium,
      dataset.attribution
    ];
    for (const cand of explicitCandidates) {
      if (typeof cand === "string") {
        const clean = cand.trim();
        if (clean && clean.toUpperCase() !== "UNSPECIFIED" && clean.toUpperCase() !== "N/A") {
          return clean;
        }
      }
    }
    const ownerAddr = String(dataset.currentOwner || dataset.owner || "").trim();
    if (/^0x[0-9a-fA-F]{40}$/.test(ownerAddr)) {
      const shortOwner = `${ownerAddr.slice(0, 6)}...${ownerAddr.slice(-4)}`;
      return isVi
        ? `Chủ sở hữu dữ liệu (${shortOwner})`
        : `Independent Provider (${shortOwner})`;
    }
  }
  return isVi
    ? "Nhà cung cấp độc lập (Chưa khai báo đơn vị)"
    : "Independent Data Provider (Unspecified Lab)";
}
