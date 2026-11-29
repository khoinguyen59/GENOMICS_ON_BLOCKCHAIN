/**
 * Pure, prototype-safe GA4GH Phenopacket v2 field extractor (H-02 / UNC-01).
 * Shared between `useGenomicCatalog.js` (React UI) and Node 22 adversarial fuzz tests.
 * Never invokes `String(obj)` on arbitrary untrusted JSON values so `{toString: null}` or
 * non-array `files: {}` / object `term.label` payloads can never throw TypeError or crash render.
 */

const KNOWN_GENE_CHROM = {
  ALDH2: "chr12",
  ADH1B: "chr4",
  ACTN3: "chr11",
  HERC2: "chr15",
  OCA2: "chr15",
  TAS2R38: "chr7",
  EDAR: "chr2",
  LCT: "chr2",
  MCM6: "chr2",
  CYP1A2: "chr15",
  ABCC11: "chr16",
  NA12878: "chr20",
  CHRM: "chrM",
};

export function asSafeString(val, fallback = "") {
  if (typeof val === "string") return val;
  if (typeof val === "number" && Number.isFinite(val)) return String(val);
  if (typeof val === "boolean") return String(val);
  return fallback;
}

export function asArray(val) {
  return Array.isArray(val) ? val : [];
}

export function asSafeNumber(val, fallback = 0) {
  if (typeof val === "number") return Number.isFinite(val) ? val : fallback;
  if (typeof val === "bigint") {
    const n = Number(val);
    return Number.isFinite(n) ? n : fallback;
  }
  if (typeof val === "string" && val.trim() !== "") {
    const n = Number(val.trim());
    return Number.isFinite(n) ? n : fallback;
  }
  return fallback;
}

function getVariationDescriptor(ipfsMeta) {
  const interps = asArray(ipfsMeta?.interpretations);
  const firstInterp = interps[0];
  if (!firstInterp || typeof firstInterp !== "object") return null;
  const genInterps = asArray(firstInterp?.diagnosis?.genomicInterpretations);
  const firstGen = genInterps[0];
  if (!firstGen || typeof firstGen !== "object") return null;
  const vd = firstGen?.variantInterpretation?.variationDescriptor;
  return vd && typeof vd === "object" ? vd : null;
}

function getPrimaryFileAttributes(ipfsMeta) {
  const metaFiles = asArray(ipfsMeta?.files);
  for (const f of metaFiles) {
    if (!f || typeof f !== "object") continue;
    const attrs = f.fileAttributes;
    if (!attrs || typeof attrs !== "object" || Array.isArray(attrs)) continue;
    if (asSafeString(attrs.fileFormat).trim().toLowerCase() !== "application/pdf") {
      return attrs;
    }
  }
  const firstAttrs = metaFiles[0]?.fileAttributes;
  return firstAttrs && typeof firstAttrs === "object" && !Array.isArray(firstAttrs) ? firstAttrs : null;
}

function extractCleanGeneSymbol(seedMatch, preset, rawPhenoGene) {
  // C-04a: Live verified IPFS Phenopacket ALWAYS takes precedence over static seed/preset fallbacks
  const phenoStr = asSafeString(rawPhenoGene).trim();
  if (phenoStr) {
    const cleaned = phenoStr.replace(/^var-/i, "").trim();
    const sym = cleaned.split(/[\s(/,:]/)[0];
    if (sym) return sym;
  }
  const seedSym = asSafeString(seedMatch?.geneSymbol).trim();
  if (seedSym) {
    return seedSym === "KHV_1000G" ? "KHV-WGS" : seedSym;
  }
  const presetSym = asSafeString(preset?.geneSymbol).trim();
  if (presetSym) {
    return presetSym.split(/[\s(/,:]/)[0] || "UNSPECIFIED";
  }
  return "UNSPECIFIED";
}

function extractCleanChromosome(seedMatch, ipfsMeta, geneSym, geneInfo) {
  // C-04a + PRIV-05: Live IPFS Phenopacket vcfRecord.chrom or Layer-2 fileAttributes.chromosome takes precedence
  const vd = getVariationDescriptor(ipfsMeta);
  const primaryAttrs = getPrimaryFileAttributes(ipfsMeta);
  const vcfChrom =
    asSafeString(vd?.vcfRecord?.chrom).trim() ||
    asSafeString(vd?.chromosome).trim() ||
    asSafeString(primaryAttrs?.chromosome).trim();
  if (vcfChrom && vcfChrom.toUpperCase() !== "UNSPECIFIED") {
    return vcfChrom;
  }
  const seedChrom = asSafeString(seedMatch?.chromosome).trim();
  if (seedChrom) return seedChrom;
  const firstDiseaseLabel =
    asSafeString(asArray(ipfsMeta?.diseases)[0]?.term?.label) ||
    asSafeString(primaryAttrs?.cohortTraitLabel);
  const vdId = asSafeString(vd?.id) || asSafeString(primaryAttrs?.variantId);
  const combined = `${asSafeString(geneSym)} ${asSafeString(geneInfo)} ${firstDiseaseLabel} ${vdId}`;
  const chromMatch = combined.match(/\b(chr(?:[1-9]|1[0-9]|2[0-2]|X|Y|M|MT))\b/i);
  if (chromMatch) {
    return chromMatch[1].toLowerCase() === "chrmt" ? "chrM" : chromMatch[1].toLowerCase().replace(/^chrm$/i, "chrM");
  }
  const upperSym = asSafeString(geneSym).toUpperCase();
  if (KNOWN_GENE_CHROM[upperSym]) return KNOWN_GENE_CHROM[upperSym];
  return "UNSPECIFIED";
}

function extractCleanRsId(seedMatch, ipfsMeta, geneInfo) {
  // C-04a + PRIV-05: Live IPFS Phenopacket rsID (variationDescriptor or Layer-2 fileAttributes.variantId) takes precedence
  const vd = getVariationDescriptor(ipfsMeta);
  const primaryAttrs = getPrimaryFileAttributes(ipfsMeta);
  const rawId = asSafeString(vd?.id).trim() || asSafeString(primaryAttrs?.variantId).trim();
  const vcfId = asSafeString(vd?.vcfRecord?.id).trim();
  const rsFromVcf = vcfId.match(/\b(rs\d+)\b/i);
  if (rsFromVcf) return rsFromVcf[1];
  const rsFromVar = rawId.match(/\b(rs\d+)\b/i);
  if (rsFromVar) return rsFromVar[1];
  if (rawId && !/^var-/i.test(rawId) && !/-LOCUS$/i.test(rawId)) return rawId;
  const seedRs = asSafeString(seedMatch?.rsId).trim();
  if (seedRs) return seedRs;
  const rsFromGene = asSafeString(geneInfo).match(/\b(rs\d+)\b/i);
  if (rsFromGene) return rsFromGene[1];
  if (rawId && !/^var-/i.test(rawId)) return rawId;
  return "N/A";
}

export function extractPhenopacketBloodGroup(ipfsMeta) {
  if (!ipfsMeta || typeof ipfsMeta !== "object" || Array.isArray(ipfsMeta)) return "";
  const measurements = asArray(ipfsMeta.measurements);
  if (measurements.length > 0) {
    const abo = measurements.find((m) => m && typeof m === "object" && asSafeString(m?.assay?.id) === "LOINC:882-1");
    const label = asSafeString(abo?.value?.ontologyClass?.label).trim() || asSafeString(abo?.value?.quantity?.value).trim();
    if (label) return label;
  }
  return asSafeString(ipfsMeta?.subject?.bloodGroup).trim() || asSafeString(ipfsMeta?.bloodType).trim();
}

export function extractSafePhenopacketFields({
  ipfsMeta,
  raw,
  seedMatch = null,
  preset = null,
}) {
  const safeMeta = ipfsMeta && typeof ipfsMeta === "object" && !Array.isArray(ipfsMeta) ? ipfsMeta : null;
  // C-04a: When a live verified IPFS Phenopacket JSON is present, it is the sole authoritative
  // source of biological fields — NEVER backfill omitted fields from static seedMatch/preset!
  // Static seedMatch/preset are used ONLY as degraded offline fallback when safeMeta === null.
  const effectiveSeed = safeMeta ? null : seedMatch;
  const effectivePreset = safeMeta ? null : preset;

  const metaFiles = asArray(safeMeta?.files);
  const summaryCidStr = asSafeString(raw?.summaryCiphertextCid);
  const rawCidStr = asSafeString(raw?.rawCiphertextCid);
  let extractedSummaryHash = null;
  if (metaFiles.length > 0) {
    const sumFile = metaFiles.find((f) => {
      if (!f || typeof f !== "object") return false;
      const fmt = asSafeString(f.fileAttributes?.fileFormat);
      const uri = asSafeString(f.uri);
      return fmt === "application/pdf" || (Boolean(summaryCidStr) && uri.includes(summaryCidStr));
    });
    extractedSummaryHash =
      asSafeString(sumFile?.fileAttributes?.summaryDataHash) ||
      asSafeString(sumFile?.fileAttributes?.rawDataHash) ||
      null;
  }
  if (!extractedSummaryHash && effectiveSeed) {
    extractedSummaryHash = asSafeString(effectiveSeed?.summaryDataHash) || null;
  }

  const vd = getVariationDescriptor(safeMeta);
  const primaryAttrs = getPrimaryFileAttributes(safeMeta);
  const phenoGene = asSafeString(vd?.geneContext?.symbol).trim() || asSafeString(primaryAttrs?.geneSymbol).trim();
  const geneSym = extractCleanGeneSymbol(effectiveSeed, effectivePreset, phenoGene);
  const phenoGeneClean = phenoGene ? phenoGene.replace(/^var-/i, "").trim() : "";
  const seedGeneSym = asSafeString(seedMatch?.geneSymbol).trim();
  const liveGeneMatchesSeed = Boolean(
    safeMeta &&
    phenoGeneClean &&
    seedGeneSym &&
    (phenoGeneClean.toUpperCase() === seedGeneSym.toUpperCase() ||
      (seedGeneSym === "KHV_1000G" && phenoGeneClean.toUpperCase() === "ALDH2") ||
      (seedGeneSym === "NA12878" && phenoGeneClean.toUpperCase() === "ZNF343") ||
      (seedGeneSym === "FASTA" && phenoGeneClean.toUpperCase() === "CHRM"))
  );
  const geneInfo = safeMeta
    ? (liveGeneMatchesSeed && asSafeString(preset?.geneSymbol)
        ? asSafeString(preset?.geneSymbol)
        : (phenoGeneClean || (rawCidStr ? `Target Locus: ${rawCidStr.substring(0, 8)}...` : "UNSPECIFIED")))
    : asSafeString(effectivePreset?.geneSymbol) ||
      asSafeString(effectiveSeed?.gene) ||
      (rawCidStr ? `Target Locus: ${rawCidStr.substring(0, 8)}...` : "UNSPECIFIED");
  const chrom = extractCleanChromosome(effectiveSeed, safeMeta, geneSym, geneInfo);
  const cleanRsId = extractCleanRsId(effectiveSeed, safeMeta, geneInfo);

  const extRefs = asArray(safeMeta?.metaData?.externalReferences);
  const phenoSigRef = asSafeString(
    extRefs.find((r) => r && typeof r === "object" && asSafeString(r.id) === "GENOCHAIN_CLINICAL_SIGNIFICANCE")?.description
  ).trim();
  // C-04a + C-04b: Live IPFS metadata is authoritative; omitted/unknown fields resolve strictly to "UNSPECIFIED"
  const sig =
    phenoSigRef ||
    asSafeString(safeMeta?.clinicalSignificance).trim() ||
    asSafeString(effectiveSeed?.clinicalSignificance).trim() ||
    asSafeString(effectivePreset?.clinicalSignificance).trim() ||
    "UNSPECIFIED";

  const firstFile = metaFiles[0] && typeof metaFiles[0] === "object" ? metaFiles[0] : null;
  const phenoCons =
    asSafeString(primaryAttrs?.variantConsequence).trim() ||
    asSafeString(firstFile?.fileAttributes?.variantConsequence).trim() ||
    asSafeString(vd?.variantConsequence).trim() ||
    asSafeString(safeMeta?.consequence).trim();
  const cons =
    phenoCons ||
    asSafeString(effectiveSeed?.consequence).trim() ||
    "UNSPECIFIED";

  const rawPhenoZyg =
    asSafeString(vd?.allelicState?.label).trim() ||
    asSafeString(primaryAttrs?.zygosity).trim();
  const normalizedPhenoZyg = (() => {
    const s = rawPhenoZyg;
    if (!s || s.toLowerCase() === "unspecified" || s.toLowerCase() === "n/a") return "";
    if (s.includes("0/1") || s.includes("1/1") || s.includes("0/0")) return s;
    const diploidMatch = s.match(/(?:^|[^0-9])(\d+)[/|](\d+)(?:$|[^0-9])/);
    if (diploidMatch) {
      const [, a1, a2] = diploidMatch;
      if (a1 === "0" && a2 === "0") return "0/0 Homozygous Ref";
      if (a1 !== a2) return "0/1 Heterozygous";
      return "1/1 Homozygous Alt";
    }
    const low = s.toLowerCase();
    if (low.includes("hetero")) return "0/1 Heterozygous";
    if (low.includes("homo") && low.includes("ref")) return "0/0 Homozygous Ref";
    if (low.includes("homo")) return "1/1 Homozygous Alt";
    return s;
  })();
  const zyg =
    normalizedPhenoZyg ||
    asSafeString(effectiveSeed?.zygosity).trim() ||
    asSafeString(effectivePreset?.zygosity).trim() ||
    "UNSPECIFIED";

  const refAssembly =
    asSafeString(vd?.vcfRecord?.genomeAssembly).trim() ||
    asSafeString(primaryAttrs?.genomeAssembly).trim() ||
    asSafeString(firstFile?.fileAttributes?.genomeAssembly).trim() ||
    asSafeString(effectiveSeed?.assembly).trim() ||
    "UNSPECIFIED";

  const metaMime = (
    asSafeString(primaryAttrs?.fileFormat).trim() ||
    asSafeString(firstFile?.fileAttributes?.fileFormat).trim() ||
    asSafeString(safeMeta?.format).trim()
  );
  const metaMimeLower = metaMime.toLowerCase();
  const parsedLiveFormat = (() => {
    if (!metaMime || metaMimeLower === "unspecified" || metaMimeLower === "n/a") return "";
    if (metaMimeLower.includes("fastq")) return "FASTQ (Reads)";
    if (metaMimeLower.includes("bam")) return "BAM (Binary)";
    if (metaMimeLower.includes("bcf")) return "BCF (Binary)";
    if (metaMimeLower.includes("c4gh") || metaMimeLower.includes("crypt4gh")) return "Crypt4GH";
    if (metaMimeLower.includes("gvcf") || metaMimeLower.includes("g.vcf")) return "gVCF";
    if (metaMimeLower.includes("gz") || metaMimeLower.includes("bgzf")) return "VCF.GZ (BGZF)";
    if (metaMimeLower.includes("fasta")) return "FASTA (Sequence)";
    if (metaMimeLower.includes("json") || metaMimeLower.includes("phenopacket")) return "GA4GH JSON";
    return metaMime;
  })();
  const dataFormat =
    parsedLiveFormat ||
    asSafeString(effectiveSeed?.format).trim() ||
    asSafeString(effectivePreset?.format).trim() ||
    "UNSPECIFIED";

  const phenoPlatform =
    asSafeString(primaryAttrs?.sequencingPlatform).trim() ||
    asSafeString(firstFile?.fileAttributes?.sequencingPlatform).trim() ||
    asSafeString(safeMeta?.platform).trim();
  const seqPlatform =
    phenoPlatform ||
    asSafeString(effectiveSeed?.platform).trim() ||
    "UNSPECIFIED";

  const phenoFeatures = asArray(safeMeta?.phenotypicFeatures);
  const hancestroFeature = phenoFeatures.find(
    (f) => f && typeof f === "object" && typeof f.type?.id === "string" && f.type.id.startsWith("HANCESTRO")
  );
  const hancestroLabel = asSafeString(hancestroFeature?.type?.label).trim();
  const firstDiseaseLabel =
    asSafeString(asArray(safeMeta?.diseases)[0]?.term?.label).trim() ||
    asSafeString(primaryAttrs?.cohortTraitLabel).trim();
  const firstNonAncestryPheno =
    phenoFeatures.find(
      (f) => f && typeof f === "object" && !(typeof f.type?.id === "string" && f.type.id.startsWith("HANCESTRO"))
    ) || phenoFeatures[0];
  const firstPhenoLabel = asSafeString(firstNonAncestryPheno?.type?.label).trim();
  const firstPhenoId = asSafeString(firstNonAncestryPheno?.type?.id).trim();
  const subjectAncestry = asSafeString(safeMeta?.subject?.ancestry).trim();
  const bloodGrp =
    extractPhenopacketBloodGroup(safeMeta) ||
    asSafeString(effectiveSeed?.bloodGroup).trim() ||
    asSafeString(effectiveSeed?.bloodType).trim() ||
    asSafeString(effectivePreset?.bloodGroup).trim() ||
    asSafeString(effectivePreset?.bloodType).trim() ||
    "N/A";
  const posVal =
    asSafeNumber(vd?.vcfRecord?.pos, 0) ||
    asSafeNumber(primaryAttrs?.position, 0) ||
    asSafeNumber(effectiveSeed?.pos, 0);

  return {
    extractedSummaryHash,
    geneSym,
    geneInfo,
    chrom,
    cleanRsId,
    sig,
    cons,
    zyg,
    refAssembly,
    dataFormat,
    seqPlatform,
    hancestroLabel,
    firstDiseaseLabel,
    firstPhenoLabel,
    firstPhenoId,
    subjectAncestry,
    bloodGrp,
    posVal,
  };
}

/**
 * Pure bilingual display & category resolver for catalog items (R1-C2 + PRIV-05):
 * - When live verified IPFS Phenopacket matches an unmodified seeded cohort (via `diseases[0].term.label`,
 *   Layer-2 `files[0].fileAttributes.cohortTraitLabel`, OR matching non-ancestry `HP:` phenotypicFeature when `diseases: []`),
 *   render English `titleEn`/`traitEn` from `fallbackPreset` in EN mode and Vietnamese `titleVi`/`traitVi` in VI mode.
 * - When live IPFS Phenopacket is genuinely modified OR partial (omitting `diseases`/`cohortTraitLabel`/`phenotypicFeatures`/`clinicalSignificance`),
 *   live IPFS is strictly authoritative — ZERO silent static backfill from `fallbackPreset`/`fallbackSeed`.
 * - Static `fallbackSeed`/`fallbackPreset` backfill applies ONLY when `ipfsMeta === null` (IPFS offline/unreachable).
 */
export function resolveCatalogDisplayFields({
  ipfsMeta,
  extracted,
  fallbackSeed = null,
  fallbackPreset = null,
  dId,
}) {
  const safeMeta = ipfsMeta && typeof ipfsMeta === "object" && !Array.isArray(ipfsMeta) ? ipfsMeta : null;
  const staticBioSeed = safeMeta ? null : fallbackSeed;
  const staticBioPreset = safeMeta ? null : fallbackPreset;

  const liveDiseaseMatchesSeed = Boolean(
    safeMeta &&
    extracted.firstDiseaseLabel &&
    fallbackSeed?.disease &&
    extracted.firstDiseaseLabel === fallbackSeed.disease
  );

  const seedHpoRaw = asSafeString(fallbackSeed?.hpoTerm).trim();
  const seedHpoPrefix = seedHpoRaw.split(/\s+/)[0];
  const seedHpoParenLabel = (seedHpoRaw.match(/\(([^)]+)\)/)?.[1] || "").trim();
  const seedPhenoLabel = asSafeString(fallbackSeed?.phenotypeLabel).trim();
  const livePhenoId = asSafeString(extracted.firstPhenoId).trim();
  const livePhenoLabel = asSafeString(extracted.firstPhenoLabel).trim();
  const allowedSeedPhenoLabels = seedPhenoLabel
    ? [seedPhenoLabel]
    : [
        seedHpoParenLabel,
        asSafeString(fallbackPreset?.traitEn).trim(),
        asSafeString(fallbackPreset?.traitVi).trim(),
      ].filter(Boolean);
  const livePhenoLabelMatchesSeed = Boolean(
    livePhenoLabel &&
    allowedSeedPhenoLabels.length > 0 &&
    allowedSeedPhenoLabels.includes(livePhenoLabel)
  );
  // PRIV-05: When diseases[] is empty on a benign cohort, allow exact HPO id+label match with fallbackSeed to resolve bilingual titles
  const liveBenignPhenoOnlyMatchesSeed = Boolean(
    safeMeta &&
    !extracted.firstDiseaseLabel &&
    seedHpoPrefix &&
    livePhenoId === seedHpoPrefix &&
    livePhenoLabelMatchesSeed
  );
  const liveCohortMatchesSeed = liveDiseaseMatchesSeed || liveBenignPhenoOnlyMatchesSeed;
  const livePhenoMatchesSeed = Boolean(
    liveCohortMatchesSeed &&
    seedHpoPrefix &&
    livePhenoId === seedHpoPrefix &&
    livePhenoLabelMatchesSeed
  );

  const liveCatVi = asSafeString(safeMeta?.categoryVi).trim();
  const liveCatEn = asSafeString(safeMeta?.categoryEn).trim();
  const liveCatGeneric = asSafeString(safeMeta?.category).trim();
  const liveSig = extracted.sig && extracted.sig !== "UNSPECIFIED" ? extracted.sig : "";
  const liveCategoryMatchesSeed = Boolean(
    safeMeta &&
    !liveCatVi &&
    !liveCatEn &&
    !liveCatGeneric &&
    liveSig &&
    fallbackSeed?.clinicalSignificance &&
    liveSig === fallbackSeed.clinicalSignificance
  );

  const primaryLiveLabel = extracted.firstDiseaseLabel || extracted.firstPhenoLabel;

  const disease =
    primaryLiveLabel ||
    asSafeString(staticBioPreset?.titleVi) ||
    asSafeString(staticBioSeed?.disease) ||
    `Molecular Genomic Cohort #${dId}`;

  const titleVi = liveCohortMatchesSeed
    ? (asSafeString(fallbackPreset?.titleVi) || primaryLiveLabel || `Mẫu Hệ Gen Phân Tử #${dId}`)
    : (primaryLiveLabel || asSafeString(staticBioPreset?.titleVi) || asSafeString(staticBioSeed?.disease) || `Mẫu Hệ Gen Phân Tử #${dId}`);

  const titleEn = liveCohortMatchesSeed
    ? (asSafeString(fallbackPreset?.titleEn) || primaryLiveLabel || `Molecular Genomic Cohort #${dId}`)
    : (primaryLiveLabel || asSafeString(staticBioPreset?.titleEn) || asSafeString(staticBioSeed?.disease) || `Molecular Genomic Cohort #${dId}`);

  const traitVi = livePhenoMatchesSeed
    ? (asSafeString(fallbackPreset?.traitVi) || extracted.firstPhenoLabel || titleVi)
    : (extracted.firstPhenoLabel || (liveCohortMatchesSeed ? titleVi : extracted.firstDiseaseLabel) || asSafeString(staticBioPreset?.traitVi) || asSafeString(staticBioSeed?.disease) || `Đặc Tính Hệ Gen #${dId}`);

  const traitEn = livePhenoMatchesSeed
    ? (asSafeString(fallbackPreset?.traitEn) || extracted.firstPhenoLabel || titleEn)
    : (extracted.firstPhenoLabel || (liveCohortMatchesSeed ? titleEn : extracted.firstDiseaseLabel) || asSafeString(staticBioPreset?.traitEn) || asSafeString(staticBioSeed?.disease) || `Genomic Trait #${dId}`);

  const category =
    liveCatGeneric ||
    liveSig ||
    asSafeString(staticBioPreset?.category) ||
    extracted.sig ||
    "UNSPECIFIED";

  const categoryVi =
    liveCatVi ||
    liveCatGeneric ||
    (liveCategoryMatchesSeed ? asSafeString(fallbackPreset?.categoryVi) : "") ||
    (safeMeta ? liveSig : asSafeString(staticBioPreset?.categoryVi)) ||
    "Mẫu Di Truyền On-Chain";

  const categoryEn =
    liveCatEn ||
    liveCatGeneric ||
    (liveCategoryMatchesSeed ? asSafeString(fallbackPreset?.categoryEn) : "") ||
    (safeMeta ? liveSig : asSafeString(staticBioPreset?.categoryEn)) ||
    "On-Chain Cohort";

  return {
    disease,
    titleVi,
    titleEn,
    traitVi,
    traitEn,
    category,
    categoryVi,
    categoryEn,
  };
}
