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

function extractCleanChromosome(seedMatch, ipfsMeta, geneSym, geneInfo, dId, hasPreset) {
  // C-04a: Live IPFS Phenopacket vcfRecord.chrom takes precedence over static seed/preset
  const vd = getVariationDescriptor(ipfsMeta);
  const vcfChrom = asSafeString(vd?.vcfRecord?.chrom).trim() || asSafeString(vd?.chromosome).trim();
  if (vcfChrom && vcfChrom.toUpperCase() !== "UNSPECIFIED") {
    return vcfChrom;
  }
  const seedChrom = asSafeString(seedMatch?.chromosome).trim();
  if (seedChrom) return seedChrom;
  const firstDiseaseLabel = asSafeString(asArray(ipfsMeta?.diseases)[0]?.term?.label);
  const vdId = asSafeString(vd?.id);
  const combined = `${asSafeString(geneSym)} ${asSafeString(geneInfo)} ${firstDiseaseLabel} ${vdId}`;
  const chromMatch = combined.match(/\b(chr(?:[1-9]|1[0-9]|2[0-2]|X|Y|M|MT))\b/i);
  if (chromMatch) {
    return chromMatch[1].toLowerCase() === "chrmt" ? "chrM" : chromMatch[1].toLowerCase().replace(/^chrm$/i, "chrM");
  }
  const upperSym = asSafeString(geneSym).toUpperCase();
  if (KNOWN_GENE_CHROM[upperSym]) return KNOWN_GENE_CHROM[upperSym];
  if (hasPreset) {
    return dId === 1 ? "chr12" : dId === 2 ? "chr11" : dId === 3 ? "chr12" : dId === 4 ? "chr2" : dId === 5 ? "chr15" : dId === 6 ? "chr16" : dId === 7 ? "chr20" : dId === 8 ? "chr15" : dId === 9 ? "chr7" : "chr2";
  }
  return "UNSPECIFIED";
}

function extractCleanRsId(seedMatch, ipfsMeta, geneInfo, dId, hasPreset) {
  // C-04a: Live IPFS Phenopacket rsID takes precedence over static seed/preset
  const vd = getVariationDescriptor(ipfsMeta);
  const rawId = asSafeString(vd?.id).trim();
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
  if (hasPreset) {
    return dId === 1 ? "rs671" : dId === 2 ? "rs1815739" : dId === 3 ? "rs671" : dId === 4 ? "rs4988235" : dId === 5 ? "rs762551" : dId === 6 ? "rs17822931" : dId === 7 ? "GIAB-NA12878" : dId === 8 ? "rs12913832" : dId === 9 ? "rs713598" : "rs3827760";
  }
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
  dId = 0,
}) {
  const safeMeta = ipfsMeta && typeof ipfsMeta === "object" && !Array.isArray(ipfsMeta) ? ipfsMeta : null;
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
  if (!extractedSummaryHash) {
    extractedSummaryHash = asSafeString(seedMatch?.summaryDataHash) || null;
  }

  const vd = getVariationDescriptor(safeMeta);
  const phenoGene = asSafeString(vd?.geneContext?.symbol).trim();
  const geneSym = extractCleanGeneSymbol(seedMatch, preset, phenoGene);
  const phenoGeneClean = phenoGene ? phenoGene.replace(/^var-/i, "").trim() : "";
  const seedGeneSym = asSafeString(seedMatch?.geneSymbol).trim();
  const liveGeneOverridesSeed = Boolean(
    phenoGeneClean &&
    seedGeneSym &&
    phenoGeneClean.toUpperCase() !== seedGeneSym.toUpperCase() &&
    !(seedGeneSym === "KHV_1000G" && phenoGeneClean.toUpperCase() === "ALDH2") &&
    !(seedGeneSym === "NA12878" && phenoGeneClean.toUpperCase() === "ZNF343")
  );
  const geneInfo = liveGeneOverridesSeed
    ? phenoGeneClean
    : asSafeString(preset?.geneSymbol) ||
      asSafeString(seedMatch?.gene) ||
      phenoGeneClean ||
      (rawCidStr ? `Target Locus: ${rawCidStr.substring(0, 8)}...` : "UNSPECIFIED");
  const chrom = extractCleanChromosome(seedMatch, safeMeta, geneSym, geneInfo, dId, Boolean(preset));
  const cleanRsId = extractCleanRsId(seedMatch, safeMeta, geneInfo, dId, Boolean(preset));

  const extRefs = asArray(safeMeta?.metaData?.externalReferences);
  const phenoSigRef = asSafeString(
    extRefs.find((r) => r && typeof r === "object" && asSafeString(r.id) === "GENOCHAIN_CLINICAL_SIGNIFICANCE")?.description
  ).trim();
  // C-04a + C-04b: Live IPFS metadata overrides static seed/preset; unknown fields default to "UNSPECIFIED" (never fabricated biology)
  const sig =
    phenoSigRef ||
    asSafeString(safeMeta?.clinicalSignificance).trim() ||
    asSafeString(seedMatch?.clinicalSignificance).trim() ||
    asSafeString(preset?.clinicalSignificance).trim() ||
    "UNSPECIFIED";

  const firstFile = metaFiles[0] && typeof metaFiles[0] === "object" ? metaFiles[0] : null;
  const phenoCons =
    asSafeString(firstFile?.fileAttributes?.variantConsequence).trim() ||
    asSafeString(vd?.variantConsequence).trim() ||
    asSafeString(safeMeta?.consequence).trim();
  const cons =
    phenoCons ||
    asSafeString(seedMatch?.consequence).trim() ||
    (preset ? ([4, 5, 8].includes(dId) ? "regulatory_variant" : dId === 2 ? "stop_gained" : dId === 7 ? "synonymous_variant" : "missense_variant") : "") ||
    "UNSPECIFIED";

  const rawPhenoZyg = asSafeString(vd?.allelicState?.label).trim();
  const normalizedPhenoZyg = (() => {
    const s = rawPhenoZyg;
    if (!s || s.toLowerCase() === "unspecified" || s.toLowerCase() === "n/a") return "";
    if (s.includes("0/1") || s.includes("1/1") || s.includes("0/0")) return s;
    if (s.includes("1/0") || s.includes("0|1") || s.includes("1|0")) return "0/1 Heterozygous";
    if (s.includes("1|1")) return "1/1 Homozygous Alt";
    if (s.includes("0|0")) return "0/0 Homozygous Ref";
    const low = s.toLowerCase();
    if (low.includes("hetero")) return "0/1 Heterozygous";
    if (low.includes("homo") && low.includes("ref")) return "0/0 Homozygous Ref";
    if (low.includes("homo")) return "1/1 Homozygous Alt";
    return s;
  })();
  const zyg =
    normalizedPhenoZyg ||
    asSafeString(seedMatch?.zygosity).trim() ||
    asSafeString(preset?.zygosity).trim() ||
    "UNSPECIFIED";

  const refAssembly =
    asSafeString(vd?.vcfRecord?.genomeAssembly).trim() ||
    asSafeString(firstFile?.fileAttributes?.genomeAssembly).trim() ||
    asSafeString(seedMatch?.assembly).trim() ||
    (preset ? (dId === 7 ? "GRCh37" : chrom === "chrM" ? "rCRS" : "GRCh38") : "") ||
    "UNSPECIFIED";

  const metaMime = (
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
    asSafeString(seedMatch?.format).trim() ||
    asSafeString(preset?.format).trim() ||
    "UNSPECIFIED";

  const phenoPlatform =
    asSafeString(firstFile?.fileAttributes?.sequencingPlatform).trim() ||
    asSafeString(safeMeta?.platform).trim();
  const seqPlatform =
    phenoPlatform ||
    asSafeString(seedMatch?.platform).trim() ||
    (preset ? (dId === 1 ? "1000 Genomes WGS" : dId === 7 ? "GATK Pipeline" : "Illumina NovaSeq") : "") ||
    "UNSPECIFIED";

  const phenoFeatures = asArray(safeMeta?.phenotypicFeatures);
  const hancestroFeature = phenoFeatures.find(
    (f) => f && typeof f === "object" && typeof f.type?.id === "string" && f.type.id.startsWith("HANCESTRO")
  );
  const hancestroLabel = asSafeString(hancestroFeature?.type?.label).trim();
  const firstDiseaseLabel = asSafeString(asArray(safeMeta?.diseases)[0]?.term?.label).trim();
  const firstPhenoLabel = asSafeString(phenoFeatures[0]?.type?.label).trim();
  const subjectAncestry = asSafeString(safeMeta?.subject?.ancestry).trim();
  const bloodGrp =
    extractPhenopacketBloodGroup(safeMeta) ||
    asSafeString(seedMatch?.bloodGroup).trim() ||
    asSafeString(seedMatch?.bloodType).trim() ||
    asSafeString(preset?.bloodGroup).trim() ||
    asSafeString(preset?.bloodType).trim() ||
    "N/A";
  const posVal = asSafeNumber(vd?.vcfRecord?.pos, 0) || asSafeNumber(seedMatch?.pos, 0);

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
    subjectAncestry,
    bloodGrp,
    posVal,
  };
}
