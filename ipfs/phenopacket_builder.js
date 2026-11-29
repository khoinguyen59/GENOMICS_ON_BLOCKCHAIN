/**
 * @file phenopacket_builder.js
 * @description Builder module for generating standard GA4GH Phenopackets Schema v2.0 metadata JSON.
 *              - Complies strictly with GA4GH Phenopackets v2 schema (Individual, PhenotypicFeature, Disease).
 *              - Eliminates non-standard schema fields in Individual (such as raw ancestry strings).
 *              - Models population descriptors via standard Human Ancestry Ontology (HANCESTRO).
 *              - Provides validation function to ensure 100% schema correctness.
 * @author Nguyễn Trọng Khôi (MSSV: 23520783)
 */

import { sha256, toUtf8Bytes } from "ethers";

/**
 * Build a GA4GH Phenopacket v2 compliant metadata object
 * @param {Object} params
 * @param {string} params.subjectId De-identified subject pseudonym (e.g. "ANON_SUBJ_9042")
 * @param {string} params.disease Name and CURIE of trait (e.g. "Population Variation", "SO:0000694")
 * @param {string} [params.diseaseCurie="SO:0000694"]
 * @param {Array<{id: string, label: string}>} [params.phenotypes=[]] Human Phenotype Ontology (HPO) terms
 * @param {Array<{gene: string, hgvs: string, zygosity: string}>} [params.variants=[]] Genomic variants
 * @param {string} [params.sex="FEMALE"] "FEMALE" | "MALE" | "OTHER_SEX" | "UNKNOWN_SEX"
 * @param {string} [params.ancestry="East Asian"] Population descriptor modeled as HANCESTRO
 * @param {string} [params.rawDataHash="0x00"] SHA-256 hash of raw genomic data for on-chain integrity check
 * @param {string} [params.rawCid=""] IPFS CID of the encrypted raw file
 * @param {string} [params.summaryCid=""] IPFS CID of the encrypted clinical summary report (PDF)
 * @param {string} [params.summaryDataHash=""] SHA-256 hash of encrypted clinical summary report
 * @returns {Object} GA4GH Phenopacket v2 JSON
 */
function getRandomSaltHex(byteLen = 16) {
  const cryptoApi = typeof window !== "undefined" && window.crypto ? window.crypto : globalThis.crypto;
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
    throw new Error("CSPRNG (crypto.getRandomValues) is required for salted pseudonym generation.");
  }
  const bytes = new Uint8Array(byteLen);
  cryptoApi.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Generate a >= 128-bit (32 hex char) salted SHA-256 subject pseudonym.
 * Uses CSPRNG random salt by default; accepts an explicit salt only when caller requests deterministic pseudonymization.
 * @param {string} rawId Raw subject identifier
 * @param {string|null} [salt=null] Optional caller-provided salt for deterministic pseudonymization
 * @returns {string} 32-char lowercase hex pseudonym digest (128-bit)
 */
export function hashPseudoId(rawId, salt = null) {
  const effectiveSalt =
    typeof salt === "string" && salt.trim().length > 0 ? salt.trim() : getRandomSaltHex(16);
  return sha256(toUtf8Bytes(`GENOCHAIN_PSEUDO_ID_V2:${effectiveSalt}:${String(rawId)}`)).slice(2, 34);
}

// R2-M4 / INV-01: Exempt ONLY deterministic hex-hashed IDs (blocking pure-numeric CCCD/SSN/MRN strings)
// and canonical 1000G / numeric SEED_COHORT codes; ALWAYS hash arbitrary user-typed COHORT_*/SEED_*/DONOR_* strings!
const STRICT_SAFE_SUBJECT_RE =
  /^(?:(?:ANON|DONOR)_(?!\d+$)[a-fA-F0-9]{12,64}|SAMPLE_1000G_[A-Z0-9]{3,10}|SEED_COHORT_\d{2,4})$/;
const LEGACY_PRESET_ANON_RE = /^ANON_[A-Z0-9]{2,12}_[0-9]{2,8}$/;

/**
 * Pseudonymize a subject identifier into a salted 128-bit ANON_<32hex> identifier unless it is
 * already a canonical hex-hashed ANON_/DONOR_ pseudonym or a canonical 1000G / numeric SEED_COHORT code.
 * Defaults to strict=true (fail-closed): ALWAYS hashes freeform COHORT_*, SEED_*, DONOR_*, SUBJ_*, MRN_*,
 * pure-numeric IDs, filenames, and names (INV-01 / H-04 / R2-M4).
 * @param {string} subjectId
 * @param {string|null} [pseudoSalt=null]
 * @param {{ strict?: boolean }} [options]
 * @returns {string}
 */
export function pseudonymizeSubjectId(subjectId, pseudoSalt = null, options = {}) {
  const rawSubject = String(subjectId || "ANON_SUBJECT").trim();
  const strict = options?.strict !== false;
  if (!pseudoSalt) {
    if (STRICT_SAFE_SUBJECT_RE.test(rawSubject)) {
      return rawSubject;
    }
    if (!strict && LEGACY_PRESET_ANON_RE.test(rawSubject)) {
      return rawSubject;
    }
  }
  return `ANON_${hashPseudoId(rawSubject, pseudoSalt)}`;
}

// UNC-03: HANCESTRO v2025-04-01 contextual ancestry mapping
// - 0755: Kinh in Ho Chi Minh City, Vietnam (1000 Genomes KHV)
// - 0502: Vietnamese
// - 0007: South East Asian
// - 0027: Han Chinese
// - 0021: Chinese
// - 0022: Korean (preserved strictly for Korean records; NOT Southeast Asian)
// - 0009: East Asian
// - 0006: South Asian
// - 0005: European
// - 0010: African
// - 0014: Hispanic or Latin American / Admixed American
// - 0015: Greater Middle Eastern
// - 0017: Oceanian
const HANCESTRO_MAP = [
  { match: /\b(?:khv|kinh\s+in\s+ho\s+chi\s+minh|vietnamese\s+kinh|kinh)\b/i, id: "HANCESTRO:0755" },
  { match: /\bviet(?:namese)?\b/i, id: "HANCESTRO:0502" },
  { match: /south\s*east\s*asian/i, id: "HANCESTRO:0007" },
  { match: /\bhan\s*chinese\b|\b(?:chb|chs)\b/i, id: "HANCESTRO:0027" },
  { match: /\bchinese\b/i, id: "HANCESTRO:0021" },
  { match: /\bkorean\b/i, id: "HANCESTRO:0022" },
  { match: /east\s*asian|\bjapanese\b|\bhan\b/i, id: "HANCESTRO:0009" },
  { match: /south\s*asian/i, id: "HANCESTRO:0006" },
  { match: /european|caucasian/i, id: "HANCESTRO:0005" },
  { match: /african/i, id: "HANCESTRO:0010" },
  { match: /admixed|american|hispanic|latino/i, id: "HANCESTRO:0014" },
  { match: /middle\s*eastern/i, id: "HANCESTRO:0015" },
  { match: /oceanian/i, id: "HANCESTRO:0017" },
];

export function resolveHancestroCurie(ancestryLabel) {
  const raw = String(ancestryLabel || "").trim();
  for (const entry of HANCESTRO_MAP) {
    if (entry.match.test(raw)) return entry.id;
  }
  return "HANCESTRO:0004"; // ancestral category root
}

/**
 * PRIV-05: Determine whether a CURIE represents a confirmed, specific clinical disease diagnosis
 * (excluding generic placeholder MONDO:0000001, HPO phenotype terms HP:*, and Sequence Ontology SO:*).
 */
export function isConfirmedClinicalDiseaseCurie(rawCurie) {
  const clean = String(rawCurie || "").trim();
  if (!clean) return false;
  if (/^(?:HP|SO):/i.test(clean)) return false;
  if (/^MONDO:0000001$/i.test(clean)) return false;
  return /^(?:MONDO:\d{7}|OMIM:\d{6}|ORPHA:\d+|DOID:\d+)$/i.test(clean);
}

/**
 * PRIV-05: Map Sequence Ontology variant-class CURIEs (e.g. SO:0001583, SO:0000694)
 * out of `diseases[]` / `phenotypicFeatures[]` to valid HPO trait CURIEs.
 */
export function resolveNonVariantPhenotypeCurie(rawCurie, traitLabel = "") {
  const clean = String(rawCurie || "").trim();
  if (/^HP:\d{7}$/i.test(clean)) {
    const [, num] = clean.split(":");
    return `HP:${num}`;
  }
  if (/^MONDO:\d{7}$/i.test(clean) && !/^MONDO:0000001$/i.test(clean)) {
    const [, num] = clean.split(":");
    return `MONDO:${num}`;
  }
  const lowTrait = String(traitLabel || "").toLowerCase();
  if (/pigment|iris|eye\s*color|melanin/.test(lowTrait)) return "HP:0001000";
  if (/taste|bitter|ptc|sensory/.test(lowTrait)) return "HP:0000223";
  if (/lactase|lactose/.test(lowTrait)) return "HP:0004789";
  if (/muscle|sprint|actn3/.test(lowTrait)) return "HP:0003011";
  if (/alcohol|acetaldehyde|caffeine|metab/.test(lowTrait)) return "HP:0001939";
  return "HP:0000005";
}

const GENE_CHROM_MAP = {
  ALDH2: "chr12",
  ADH1B: "chr4",
  KHV_1000G: "chr12",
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
  ZNF343: "chr20",
  BRCA1: "chr17",
  BRCA2: "chr13",
  TP53: "chr17",
  APOE: "chr19",
  CYP2C19: "chr10",
  CFTR: "chr7",
  SLCO1B1: "chr12",
  G6PD: "chrX",
  CHRM: "chrM",
};

const GENE_HGNC_MAP = {
  ALDH2: "HGNC:404",
  ADH1B: "HGNC:250",
  ACTN3: "HGNC:166",
  HERC2: "HGNC:4868",
  OCA2: "HGNC:8101",
  TAS2R38: "HGNC:9584",
  EDAR: "HGNC:2895",
  LCT: "HGNC:6530",
  MCM6: "HGNC:6949",
  CYP1A2: "HGNC:2596",
  ABCC11: "HGNC:14639",
  ZNF343: "HGNC:16220",
  BRCA1: "HGNC:1100",
  BRCA2: "HGNC:1101",
  TP53: "HGNC:11998",
  APOE: "HGNC:613",
  CYP2C19: "HGNC:2621",
  CFTR: "HGNC:1884",
  SLCO1B1: "HGNC:10959",
  G6PD: "HGNC:4057",
};

export function resolveHgncValueId(geneSymbol, explicitValueId = "") {
  const exp = String(explicitValueId || "").trim();
  if (/^HGNC:\d+$/.test(exp)) return exp;
  const sym = String(geneSymbol || "").trim();
  const mapped = GENE_HGNC_MAP[sym.toUpperCase()];
  if (mapped) return mapped;
  // F28: Never emit invalid non-numeric CURIEs (e.g. "HGNC:UNKNOWN_GENE" / "HGNC:SAMTOOLS").
  // Return null so GA4GH v2 GeneDescriptor omits valueId cleanly when no numeric HGNC ID exists.
  return null;
}

function resolveCleanGeneSymbol(rawGene) {
  const str = String(rawGene || "").trim();
  if (!str) return "GENOME";
  if (/^KHV[_-]/i.test(str)) return "ALDH2";
  if (/^SAMTOOLS/i.test(str)) return "SAMTOOLS";
  if (/^NA12878/i.test(str)) return "ZNF343";
  const known = str.match(/\b(ALDH2|ADH1B|ACTN3|HERC2|OCA2|TAS2R38|EDAR|LCT|MCM6|CYP1A2|ABCC11|ZNF343|chrM)\b/i);
  if (known) return known[1] === "chrM" ? "chrM" : known[1].toUpperCase();
  return str.split(/[\s(/,:]/)[0] || "GENOME";
}

function resolveCleanRsId(variant, explicitRsId, cleanGene, disease) {
  const candidates = [variant?.rsId, variant?.id, explicitRsId, variant?.gene, variant?.hgvs, disease];
  for (const c of candidates) {
    const m = String(c || "").match(/\b(rs\d+)\b/i);
    if (m) return m[1];
  }
  if (variant?.rsId && String(variant.rsId).trim()) return String(variant.rsId).trim();
  if (explicitRsId && String(explicitRsId).trim()) return String(explicitRsId).trim();
  return `${cleanGene}-LOCUS`;
}

function resolveChromosome(variant, explicitChrom, cleanGene, disease, normalizedFormatUpper) {
  const candidates = [variant?.chrom, variant?.chromosome, explicitChrom, variant?.gene, disease];
  for (const c of candidates) {
    const str = String(c || "").trim();
    if (!str) continue;
    const m = str.match(/\b(chr(?:[1-9]|1\d|2[0-2]|X|Y|M|MT))\b/i);
    if (m) return m[1].toUpperCase().startsWith("CHR") ? `chr${m[1].slice(3).toUpperCase()}` : m[1];
    if (/^(?:[1-9]|1\d|2[0-2]|X|Y|M|MT)$/i.test(str)) return `chr${str.toUpperCase()}`;
  }
  if (GENE_CHROM_MAP[cleanGene]) return GENE_CHROM_MAP[cleanGene];
  if (normalizedFormatUpper === "FASTA") return "chrM";
  if (normalizedFormatUpper === "FASTQ") return "WGS";
  return "Multi-locus";
}

const BLOOD_GROUP_SNOMED_MAP = {
  "O+": "SNOMED:278149003",
  "O-": "SNOMED:278150003",
  "A+": "SNOMED:278152006",
  "A-": "SNOMED:278153001",
  "B+": "SNOMED:278154007",
  "B-": "SNOMED:278155008",
  "AB+": "SNOMED:278156009",
  "AB-": "SNOMED:278157000",
};

const VALID_ACMG_CLASSIFICATIONS = new Set([
  "NOT_PROVIDED",
  "BENIGN",
  "LIKELY_BENIGN",
  "UNCERTAIN_SIGNIFICANCE",
  "LIKELY_PATHOGENIC",
  "PATHOGENIC",
]);

const NON_PATHOLOGICAL_ACMG_CLASSIFICATIONS = new Set([
  "NOT_PROVIDED",
  "BENIGN",
  "LIKELY_BENIGN",
  "UNCERTAIN_SIGNIFICANCE",
]);

const VALID_GA4GH_SEX_ENUMS = new Set(["UNKNOWN_SEX", "FEMALE", "MALE", "OTHER_SEX"]);

const PROHIBITED_CLINICAL_CURIE_RE =
  /(?:^|[^A-Za-z0-9])(?:NCIT[:_]C(?:16355|168829|3262|9305)|MONDO[:_](?:0004992|0007254)|HP[:_]0002664)(?![0-9])/i;

function hasProhibitedClinicalTerm(rawValue) {
  const s = String(rawValue || "").trim();
  if (!s) return false;
  if (PROHIBITED_CLINICAL_CURIE_RE.test(s)) return true;
  // Split underscore/punctuation-joined tokens (e.g. PATHOGENIC_LOW_PENETRANCE) while honoring NON-PATHOGENIC(ITY) negations
  const spaced = s.replace(/[_/.,;:()-]+/g, " ").replace(/\s+/g, " ").trim();
  const withoutNegated = spaced.replace(/\bNON\s+(?:LIKELY\s+)?(?:PATHOGENIC(?:ITY)?|CAUSATIVE)\b/gi, "");
  return /\b(?:LIKELY\s+PATHOGENIC|PATHOGENIC(?:ITY)?|CAUSATIVE)\b/i.test(withoutNegated);
}

function normalizeAcmgClassification(rawValue) {
  const rawStr = String(rawValue || "").trim();
  const raw = rawStr.toUpperCase().replace(/[\s-]+/g, "_");
  // F29 / INV-11: Fail CLOSED on prohibited pathological clinical inputs instead of silently falsifying to BENIGN!
  if (
    raw === "PATHOGENIC" ||
    raw === "LIKELY_PATHOGENIC" ||
    raw === "CAUSATIVE" ||
    hasProhibitedClinicalTerm(rawStr)
  ) {
    throw new Error(
      `INV-11 fail-closed policy violation: prohibited pathological clinical classification '${rawStr}' cannot be published in a non-pathological GenoChain Phenopacket.`
    );
  }
  // PRIV-02: Missing, empty, or unspecified ACMG inputs MUST NOT silently fabricate "BENIGN"!
  if (!raw || raw === "UNSPECIFIED" || raw === "UNKNOWN" || raw === "N/A" || raw === "NONE" || raw === "NOT_PROVIDED") {
    return "NOT_PROVIDED";
  }
  if (NON_PATHOLOGICAL_ACMG_CLASSIFICATIONS.has(raw)) return raw;
  if (raw.includes("UNCERTAIN") || raw === "VUS") return "UNCERTAIN_SIGNIFICANCE";
  if (raw.includes("LIKELY_BENIGN") && !raw.includes("BENIGN_OR")) return "LIKELY_BENIGN";
  if (raw.includes("BENIGN") || raw === "NON_PATHOGENIC") return "BENIGN";
  return "UNCERTAIN_SIGNIFICANCE";
}

const MAX_PHENOPACKET_TREE_DEPTH = 24;

function collectProhibitedTreeErrors(node, fieldPath = "", errors = [], seenNodes = new WeakSet(), depth = 0) {
  if (errors.length >= 128) return errors;
  if (depth > MAX_PHENOPACKET_TREE_DEPTH) {
    errors.push(
      `Phenopacket nesting depth exceeds maximum allowed limit (${MAX_PHENOPACKET_TREE_DEPTH})${fieldPath ? ` at ${fieldPath}` : ""}`
    );
    return errors;
  }
  if (node === null || node === undefined) return errors;
  if (typeof node === "string") {
    if (hasProhibitedClinicalTerm(node)) {
      errors.push(`INV-11 prohibited pathological term/CURIE '${node.trim()}' in ${fieldPath || "root"}`);
    }
    return errors;
  }
  if (typeof node !== "object") return errors;
  if (seenNodes.has(node)) return errors;
  seenNodes.add(node);
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      collectProhibitedTreeErrors(node[i], `${fieldPath}[${i}]`, errors, seenNodes, depth + 1);
      if (errors.length >= 128) break;
    }
    return errors;
  }
  for (const [k, v] of Object.entries(node)) {
    collectProhibitedTreeErrors(v, fieldPath ? `${fieldPath}.${k}` : k, errors, seenNodes, depth + 1);
    if (errors.length >= 128) break;
  }
  return errors;
}

function resolveBloodGroupSnomedCurie(bloodGroup) {
  return BLOOD_GROUP_SNOMED_MAP[bloodGroup] || "SNOMED:365636006";
}

export function buildPhenopacket({
  subjectId,
  pseudoSalt = null,
  strict = true,
  disease,
  diseaseCurie = "",
  clinicalSignificance = "",
  zygosity = "",
  phenotypes = [],
  variants = [],
  sex = "UNKNOWN_SEX",
  ancestry = "East Asian",
  bloodGroup = "",
  rawDataHash = "0x00",
  rawCid = "",
  summaryCid = "",
  summaryDataHash = "",
  fileFormat = "",
  format = "",
  fileSize = 0,
  chromosome = "",
  rsId = "",
  pos = 0,
  genomeAssembly = "GRCh38",
  consequence = "",
  platform = "",
  created = "",
}) {
  const rawClinicalSig =
    typeof clinicalSignificance === "string" ? clinicalSignificance.trim() : "";
  // F29 / INV-11 / SW-V7-S5-L01: Fail CLOSED on prohibited pathological terms & oncology/pathogenic CURIEs
  if (rawClinicalSig && hasProhibitedClinicalTerm(rawClinicalSig)) {
    throw new Error(
      `INV-11 fail-closed policy violation: prohibited clinicalSignificance '${rawClinicalSig}' is rejected (non-pathological payloads only).`
    );
  }
  if (hasProhibitedClinicalTerm(diseaseCurie)) {
    throw new Error(
      `INV-11 fail-closed policy violation: prohibited diseaseCurie '${diseaseCurie}' is rejected (non-pathological payloads only).`
    );
  }
  if (hasProhibitedClinicalTerm(disease)) {
    throw new Error(
      `INV-11 fail-closed policy violation: prohibited disease label '${disease}' is rejected (non-pathological payloads only).`
    );
  }
  if (Array.isArray(phenotypes)) {
    for (const p of phenotypes) {
      if (hasProhibitedClinicalTerm(p?.id) || hasProhibitedClinicalTerm(p?.label)) {
        throw new Error(
          `INV-11 fail-closed policy violation: prohibited phenotype '${p?.id || p?.label}' is rejected (non-pathological payloads only).`
        );
      }
    }
  }
  for (const [fieldName, fieldVal] of [
    ["ancestry", ancestry],
    ["consequence", consequence],
    ["platform", platform],
    ["genomeAssembly", genomeAssembly],
  ]) {
    if (hasProhibitedClinicalTerm(fieldVal)) {
      throw new Error(
        `INV-11 fail-closed policy violation: prohibited ${fieldName} '${fieldVal}' is rejected (non-pathological payloads only).`
      );
    }
  }
  const cleanClinicalSignificance = rawClinicalSig;
  const normalizedSex = String(sex || "UNKNOWN_SEX").trim().toUpperCase();
  if (!VALID_GA4GH_SEX_ENUMS.has(normalizedSex)) {
    throw new Error(
      `Invalid GA4GH Phenopacket subject.sex '${sex}': expected one of UNKNOWN_SEX, FEMALE, MALE, OTHER_SEX.`
    );
  }
  const cleanDefaultZygosity =
    typeof zygosity === "string" ? zygosity.trim() : "";
  const cleanBloodGroup =
    typeof bloodGroup === "string" &&
    /^(O|A|B|AB)[+-]$/i.test(bloodGroup.trim())
      ? bloodGroup.trim().toUpperCase()
      : "";
  const safeSubjectId = pseudonymizeSubjectId(subjectId, pseudoSalt, { strict });
  const files = [];

  // Dynamically resolve actual dataset format (e.g. FASTQ, BAM, CRAM, VCF, PHENOPACKET, FASTA)
  const resolvedFormatRaw = String(format || fileFormat || "VCF").trim();
  const normalizedFormatUpper = resolvedFormatRaw.toUpperCase().replace(/\s*V\d+(\.\d+)?/i, "").trim() || "VCF";
  const fileExt = normalizedFormatUpper.toLowerCase().replace(/[^a-z0-9]/g, "");

  // PRIV-05: Normalize & INV-11-validate every variant upfront regardless of whether a clinical diagnosis exists
  const normalizedVariants = (Array.isArray(variants) ? variants : []).map((v) => {
    const cleanGene = resolveCleanGeneSymbol(v.symbol || v.gene);
    const cleanRsId = resolveCleanRsId(v, rsId, cleanGene, disease);
    const resolvedChrom = resolveChromosome(v, chromosome, cleanGene, disease, normalizedFormatUpper);
    const resolvedPos = Number(v.pos || pos || 0);
    const resolvedAssembly = v.genomeAssembly || genomeAssembly || "GRCh38";
    const resolvedZygosity = String(v.zygosity || cleanDefaultZygosity || "").trim();
    const normalizedZygosity = resolvedZygosity.toLowerCase();
    const gtMatch = normalizedZygosity.match(/(?:^|[^0-9])(\d+)[\/|](\d+)(?:[^0-9]|$)/);
    let allelicStateId;
    if (gtMatch) {
      const [, a1, a2] = gtMatch;
      if (a1 !== a2) {
        allelicStateId = "GENO:0000135"; // heterozygous (0/1, 1/0, 0|1, 1|0, 0|2, 1|2, ...)
      } else if (a1 === "0") {
        allelicStateId = "GENO:0000036"; // reference / homozygous ref (0/0, 0|0)
      } else {
        allelicStateId = "GENO:0000136"; // homozygous alt (1/1, 1|1, 2/2, 2|2, ...)
      }
    } else if (normalizedZygosity.includes("hetero")) {
      allelicStateId = "GENO:0000135";
    } else if (normalizedZygosity.includes("homo") && normalizedZygosity.includes("ref")) {
      allelicStateId = "GENO:0000036";
    } else if (normalizedZygosity.includes("homo")) {
      allelicStateId = "GENO:0000136";
    } else if (normalizedZygosity.includes("hemi")) {
      allelicStateId = "GENO:0000134";
    } else {
      allelicStateId = "GENO:0000137";
    }
    const acmgClassification = normalizeAcmgClassification(
      v.pathogenicity || v.clinicalSignificance || cleanClinicalSignificance
    );
    const rawInterpStatus = String(v.interpretationStatus || "").trim().toUpperCase();
    if (rawInterpStatus === "CAUSATIVE" || hasProhibitedClinicalTerm(rawInterpStatus)) {
      throw new Error(
        `INV-11 fail-closed policy violation: prohibited interpretationStatus '${v.interpretationStatus}' is rejected (non-pathological payloads only).`
      );
    }
    const safeInterpretationStatus =
      rawInterpStatus &&
      ["UNKNOWN_STATUS", "REJECTED", "CANDIDATE", "CONTRIBUTORY"].includes(rawInterpStatus)
        ? rawInterpStatus
        : "CONTRIBUTORY";
    const resolvedHgncId = resolveHgncValueId(cleanGene, v.hgncId || v.valueId);
    return {
      cleanGene,
      cleanRsId,
      resolvedChrom,
      resolvedPos,
      resolvedAssembly,
      resolvedZygosity,
      allelicStateId,
      acmgClassification,
      safeInterpretationStatus,
      resolvedHgncId,
    };
  });

  const trimmedDiseaseCurie = String(diseaseCurie || "").trim();
  const hasConfirmedClinicalDisease = isConfirmedClinicalDiseaseCurie(trimmedDiseaseCurie);
  const normalizedDiseaseCurie = hasConfirmedClinicalDisease
    ? `${trimmedDiseaseCurie.split(":")[0].toUpperCase()}:${trimmedDiseaseCurie.split(":")[1]}`
    : "";
  const cleanDiseaseLabel = String(disease || "").trim();

  // PRIV-05: In Layer-2 encrypted Phenopackets without a confirmed clinical disease diagnosis,
  // store GenoChain's non-diagnostic variant summary keys inside standard GA4GH files[0].fileAttributes
  // (map<string, string>) instead of inventing placeholder diseases / diagnosis objects.
  const shouldEmitRawFileEntry =
    Boolean(rawCid) || (!hasConfirmedClinicalDisease && (normalizedVariants.length > 0 || Boolean(cleanDiseaseLabel)));
  if (shouldEmitRawFileEntry) {
    const rawFileAttributes = {
      fileFormat: String(resolvedFormatRaw || "VCF"),
      genomeAssembly: String(genomeAssembly || "GRCh38"),
      isEncrypted: "true",
      encryptionAlgorithm: "AES-256-GCM",
      rawDataHash: String(rawDataHash),
    };
    if (fileSize && Number(fileSize) > 0) {
      rawFileAttributes.fileSize = String(Number(fileSize));
    }
    if (typeof platform === "string" && platform.trim()) {
      rawFileAttributes.sequencingPlatform = platform.trim();
    }
    if (typeof consequence === "string" && consequence.trim()) {
      rawFileAttributes.variantConsequence = consequence.trim();
    }
    if (!hasConfirmedClinicalDisease) {
      if (cleanDiseaseLabel) {
        rawFileAttributes.cohortTraitLabel = cleanDiseaseLabel;
      }
      if (normalizedVariants.length > 0) {
        const primary = normalizedVariants[0];
        rawFileAttributes.geneSymbol = primary.cleanGene;
        if (primary.resolvedHgncId) {
          rawFileAttributes.hgncId = primary.resolvedHgncId;
        }
        rawFileAttributes.variantId = primary.cleanRsId;
        rawFileAttributes.chromosome = primary.resolvedChrom;
        if (primary.resolvedPos > 0) {
          rawFileAttributes.position = String(primary.resolvedPos);
        }
        rawFileAttributes.zygosity = primary.resolvedZygosity || "unspecified";
        rawFileAttributes.allelicStateId = primary.allelicStateId;
        rawFileAttributes.acmgClassification = primary.acmgClassification;
        for (let idx = 1; idx < normalizedVariants.length; idx++) {
          const extra = normalizedVariants[idx];
          const pfx = `variant${idx + 1}`;
          rawFileAttributes[`${pfx}_geneSymbol`] = extra.cleanGene;
          if (extra.resolvedHgncId) {
            rawFileAttributes[`${pfx}_hgncId`] = extra.resolvedHgncId;
          }
          rawFileAttributes[`${pfx}_variantId`] = extra.cleanRsId;
          rawFileAttributes[`${pfx}_chromosome`] = extra.resolvedChrom;
          if (extra.resolvedPos > 0) {
            rawFileAttributes[`${pfx}_position`] = String(extra.resolvedPos);
          }
          rawFileAttributes[`${pfx}_zygosity`] = extra.resolvedZygosity || "unspecified";
          rawFileAttributes[`${pfx}_allelicStateId`] = extra.allelicStateId;
          rawFileAttributes[`${pfx}_acmgClassification`] = extra.acmgClassification;
        }
      }
    }
    files.push({
      uri: rawCid ? `ipfs://${rawCid}` : `urn:genochain:encrypted-vcf:${safeSubjectId}`,
      individualToFileIdentifiers: { [safeSubjectId]: `${safeSubjectId}.${fileExt || "vcf"}` },
      fileAttributes: rawFileAttributes,
    });
  }

  if (summaryCid) {
    const summaryFileAttributes = {
      fileFormat: "application/pdf",
      description: "Clinical Bio-Informatics Summary Report (ISO 32000 / PDF-1.4)",
      isEncrypted: "true",
      encryptionAlgorithm: "AES-256-GCM",
    };
    if (summaryDataHash) {
      summaryFileAttributes.summaryDataHash = String(summaryDataHash);
    }
    files.push({
      uri: `ipfs://${summaryCid}`,
      individualToFileIdentifiers: { [safeSubjectId]: `${safeSubjectId}_summary.pdf` },
      fileAttributes: summaryFileAttributes,
    });
  }

  const measurements = cleanBloodGroup
    ? [
        {
          assay: {
            id: "LOINC:882-1",
            label: "ABO and Rh group [Type] in Blood",
          },
          value: {
            ontologyClass: {
              id: resolveBloodGroupSnomedCurie(cleanBloodGroup),
              label: cleanBloodGroup,
            },
          },
        },
      ]
    : [];

  const phenopacket = {
    id: `phenopacket-${safeSubjectId}`,
    files: files,
    // Strict GA4GH v2 Individual schema (zero non-standard fields; bloodGroup modeled in measurements LOINC:882-1)
    subject: {
      id: safeSubjectId,
      sex: normalizedSex,
      karyotypicSex: normalizedSex === "FEMALE" ? "XX" : normalizedSex === "MALE" ? "XY" : "UNKNOWN_KARYOTYPE",
      taxonomy: {
        id: "NCBITaxon:9606",
        label: "Homo sapiens",
      },
      vitalStatus: {
        status: "ALIVE",
      },
    },
    ...(measurements.length > 0 ? { measurements } : {}),
    phenotypicFeatures: (() => {
      const ancestryCurie = resolveHancestroCurie(ancestry);
      const seenPhenoIds = new Set();
      const features = [];
      for (const p of phenotypes) {
        const rawId = typeof p?.id === "string" ? p.id.trim() : "";
        const rawLabel = typeof p?.label === "string" ? p.label.trim() : "";
        if (!rawId && !rawLabel) continue;
        // PRIV-05: Never place Sequence Ontology (SO:) variant consequence CURIEs into phenotypicFeatures[]
        const mappedId = /^SO:/i.test(rawId)
          ? resolveNonVariantPhenotypeCurie(rawId, `${rawLabel} ${cleanDiseaseLabel}`.trim())
          : (rawId || resolveNonVariantPhenotypeCurie("", `${rawLabel} ${cleanDiseaseLabel}`.trim()));
        const mappedLabel = /^SO:/i.test(rawId) && /^(?:missense_variant|stop_gained|synonymous_variant|intron_variant|regulatory_variant|snv_sequencing_read)$/i.test(rawLabel)
          ? (cleanDiseaseLabel || rawLabel)
          : (rawLabel || cleanDiseaseLabel || "Phenotypic trait");
        if (!seenPhenoIds.has(mappedId)) {
          seenPhenoIds.add(mappedId);
          features.push({
            type: {
              id: mappedId,
              label: mappedLabel,
            },
            excluded: false,
          });
        }
      }
      // PRIV-05: When no confirmed clinical disease diagnosis exists, represent benign phenotypic trait under HP: in phenotypicFeatures[]
      if (!hasConfirmedClinicalDisease && (cleanDiseaseLabel || /^HP:/i.test(trimmedDiseaseCurie))) {
        const hasNonAncestryPheno = features.some((f) => !String(f.type?.id || "").startsWith("HANCESTRO:"));
        if (!hasNonAncestryPheno) {
          const traitHpId = resolveNonVariantPhenotypeCurie(trimmedDiseaseCurie, cleanDiseaseLabel);
          if (!seenPhenoIds.has(traitHpId)) {
            seenPhenoIds.add(traitHpId);
            features.push({
              type: {
                id: traitHpId,
                label: cleanDiseaseLabel || "Phenotypic trait",
              },
              excluded: false,
            });
          }
        }
      }
      if (!features.some((f) => f.type?.id === ancestryCurie)) {
        // Ancestry modeled as a standard population descriptor feature
        features.push({
          type: {
            id: ancestryCurie,
            label: ancestry,
          },
          excluded: false,
        });
      }
      return features;
    })(),
    diseases: hasConfirmedClinicalDisease
      ? [
          {
            term: {
              id: normalizedDiseaseCurie,
              label: cleanDiseaseLabel || normalizedDiseaseCurie,
            },
          },
        ]
      : [],
    interpretations: hasConfirmedClinicalDisease
      ? [
          {
            id: `interpretation-${safeSubjectId}`,
            progressStatus: "COMPLETED",
            diagnosis: {
              disease: {
                id: normalizedDiseaseCurie,
                label: cleanDiseaseLabel || normalizedDiseaseCurie,
              },
              genomicInterpretations: normalizedVariants.map((nv) => ({
                subjectOrBiosampleId: safeSubjectId,
                interpretationStatus: nv.safeInterpretationStatus,
                variantInterpretation: {
                  acmgPathogenicityClassification: nv.acmgClassification,
                  variationDescriptor: {
                    id: nv.cleanRsId,
                    geneContext: {
                      ...(nv.resolvedHgncId ? { valueId: nv.resolvedHgncId } : {}),
                      symbol: nv.cleanGene,
                    },
                    vcfRecord: {
                      genomeAssembly: nv.resolvedAssembly,
                      chrom: nv.resolvedChrom,
                      ...(nv.resolvedPos > 0 ? { pos: nv.resolvedPos } : {}),
                      id: nv.cleanRsId,
                    },
                    expressions: [
                      {
                        syntax: "hgvs",
                        value: "[REDACTED_PROTECTED_UNDER_ENCRYPTED_PAYLOAD]",
                      },
                    ],
                    allelicState: {
                      id: nv.allelicStateId,
                      label: nv.resolvedZygosity || "unspecified",
                    },
                  },
                },
              })),
            },
          },
        ]
      : [],
    metaData: {
      created: typeof created === "string" && created.trim() ? created.trim() : new Date().toISOString(),
      createdBy: "GenomicsBlockchainRegistry_v2",
      resources: [
        {
          id: "hp",
          name: "Human Phenotype Ontology",
          url: "http://purl.obolibrary.org/obo/hp.owl",
          version: "2024-04-26",
          namespacePrefix: "HP",
          iriPrefix: "http://purl.obolibrary.org/obo/HP_",
        },
        {
          id: "mondo",
          name: "Mondo Disease Ontology",
          url: "http://purl.obolibrary.org/obo/mondo.owl",
          version: "2024-05-07",
          namespacePrefix: "MONDO",
          iriPrefix: "http://purl.obolibrary.org/obo/MONDO_",
        },
        {
          id: "hancestro",
          name: "Human Ancestry Ontology",
          url: "http://purl.obolibrary.org/obo/hancestro.owl",
          version: "2025-04-01",
          namespacePrefix: "HANCESTRO",
          iriPrefix: "http://purl.obolibrary.org/obo/HANCESTRO_",
        },
        {
          id: "loinc",
          name: "Logical Observation Identifiers Names and Codes",
          url: "https://loinc.org",
          version: "2.77",
          namespacePrefix: "LOINC",
          iriPrefix: "https://loinc.org/",
        },
        {
          id: "snomed",
          name: "SNOMED Clinical Terms",
          url: "https://www.snomed.org",
          version: "2024-03-01",
          namespacePrefix: "SNOMED",
          iriPrefix: "http://snomed.info/id/",
        },
        {
          id: "ncbitaxon",
          name: "NCBI Organismal Classification",
          url: "http://purl.obolibrary.org/obo/ncbitaxon.owl",
          version: "2024-04",
          namespacePrefix: "NCBITaxon",
          iriPrefix: "http://purl.obolibrary.org/obo/NCBITaxon_",
        },
        {
          id: "hgnc",
          name: "HUGO Gene Nomenclature Committee",
          url: "https://www.genenames.org",
          version: "2024-04",
          namespacePrefix: "HGNC",
          iriPrefix: "https://www.genenames.org/data/gene-symbol-report/#!/hgnc_id/HGNC:",
        },
        {
          id: "so",
          name: "Sequence Ontology",
          url: "http://purl.obolibrary.org/obo/so.owl",
          version: "2024-06-06",
          namespacePrefix: "SO",
          iriPrefix: "http://purl.obolibrary.org/obo/SO_",
        },
        {
          id: "geno",
          name: "Genotype Ontology",
          url: "http://purl.obolibrary.org/obo/geno.owl",
          version: "2023-10-08",
          namespacePrefix: "GENO",
          iriPrefix: "http://purl.obolibrary.org/obo/GENO_",
        },
      ],
      phenopacketSchemaVersion: "2.0.0",
      externalReferences: [
        {
          id: "GENOMICS_BLOCKCHAIN_INTEGRITY",
          description: `SHA-256 rawDataHash: ${rawDataHash}`,
        },
        ...(cleanClinicalSignificance
          ? [
              {
                id: "GENOCHAIN_CLINICAL_SIGNIFICANCE",
                description: cleanClinicalSignificance,
              },
            ]
          : []),
      ],
    },
  };
  // SW-V8-S5-L03 / INV-11: Run identical recursive prohibited-term tree scan on built Phenopacket
  // so buildPhenopacket() fails closed symmetrically with validatePhenopacketSchema().
  const builtTreeErrors = collectProhibitedTreeErrors(phenopacket);
  if (builtTreeErrors.length > 0) {
    throw new Error(`INV-11 fail-closed policy violation: ${builtTreeErrors[0]}`);
  }
  return phenopacket;
}

/**
 * PRIV-01: Build a public cohort-level GA4GH Phenopacket v2 descriptor for `metadataCid` / `tokenURI`
 * that exposes ZERO individual sensitive plaintext attributes (`gene`, `rsId`, `chrom:pos`, `zygosity`,
 * `sex`, `bloodGroup`, `ancestry`, `diseases`) while anchoring `rawDataHash`, `summaryDataHash`, and
 * the AES-256-GCM DEK-encrypted full clinical Phenopacket envelope (`GENOCHAIN_ENCRYPTED_PHENOPACKET_V2`).
 */
export function buildPublicCohortPhenopacket({
  cohortId = "",
  fileFormat = "VCF",
  format = "",
  fileSize = 0,
  platform = "",
  rawDataHash = "0x00",
  rawCid = "",
  summaryCid = "",
  summaryDataHash = "",
  encryptedClinicalEnvelopeHex = "",
  created = "",
} = {}) {
  for (const [fieldName, fieldVal] of [
    ["fileFormat", fileFormat],
    ["format", format],
    ["platform", platform],
  ]) {
    if (hasProhibitedClinicalTerm(fieldVal)) {
      throw new Error(
        `INV-11 fail-closed policy violation: prohibited ${fieldName} '${fieldVal}' is rejected.`
      );
    }
  }
  const cohortHash = hashPseudoId(String(cohortId || rawDataHash || "COHORT")).slice(0, 16);
  const safeCohortSubjectId = `ANON_${cohortHash}0000000000000000`;
  const resolvedFormatRaw = String(format || fileFormat || "VCF").trim();
  const files = [];

  if (rawCid) {
    const rawAttrs = {
      fileFormat: resolvedFormatRaw,
      isEncrypted: "true",
      encryptionAlgorithm: "AES-256-GCM",
      rawDataHash: String(rawDataHash),
    };
    if (fileSize && Number(fileSize) > 0) {
      rawAttrs.fileSize = String(Number(fileSize));
    }
    if (typeof platform === "string" && platform.trim()) {
      rawAttrs.sequencingPlatform = platform.trim();
    }
    files.push({
      uri: `ipfs://${rawCid}`,
      fileAttributes: rawAttrs,
    });
  }

  if (summaryCid) {
    const sumAttrs = {
      fileFormat: "application/pdf",
      description: "Encrypted Genomic Summary Report (ISO 32000 / PDF-1.4)",
      isEncrypted: "true",
      encryptionAlgorithm: "AES-256-GCM",
    };
    if (summaryDataHash) {
      sumAttrs.summaryDataHash = String(summaryDataHash);
    }
    files.push({
      uri: `ipfs://${summaryCid}`,
      fileAttributes: sumAttrs,
    });
  }

  const cleanEnvHex = String(encryptedClinicalEnvelopeHex || "").trim().replace(/^0x/i, "").toLowerCase();
  if (cleanEnvHex && (!/^[0-9a-f]+$/.test(cleanEnvHex) || cleanEnvHex.length % 2 !== 0)) {
    throw new Error("Invalid encryptedClinicalEnvelopeHex: expected even-length hexadecimal string.");
  }

  const publicPacket = {
    id: `phenopacket-cohort-${cohortHash}`,
    files,
    subject: {
      id: safeCohortSubjectId,
      sex: "UNKNOWN_SEX",
      karyotypicSex: "UNKNOWN_KARYOTYPE",
      taxonomy: {
        id: "NCBITaxon:9606",
        label: "Homo sapiens",
      },
    },
    phenotypicFeatures: [],
    metaData: {
      created: typeof created === "string" && created.trim() ? created.trim() : new Date().toISOString(),
      createdBy: "GenomicsBlockchainRegistry_v2",
      resources: [
        {
          id: "ncbitaxon",
          name: "NCBI Organismal Classification",
          url: "http://purl.obolibrary.org/obo/ncbitaxon.owl",
          version: "2024-04",
          namespacePrefix: "NCBITaxon",
          iriPrefix: "http://purl.obolibrary.org/obo/NCBITaxon_",
        },
      ],
      phenopacketSchemaVersion: "2.0.0",
      externalReferences: [
        {
          id: "GENOMICS_BLOCKCHAIN_INTEGRITY",
          description: `SHA-256 rawDataHash: ${rawDataHash}`,
        },
        ...(cleanEnvHex
          ? [
              {
                id: "GENOCHAIN_ENCRYPTED_PHENOPACKET_V2",
                description: `AES-256-GCM:${cleanEnvHex}`,
              },
            ]
          : []),
      ],
    },
  };

  const builtTreeErrors = collectProhibitedTreeErrors(publicPacket);
  if (builtTreeErrors.length > 0) {
    throw new Error(`INV-11 fail-closed policy violation: ${builtTreeErrors[0]}`);
  }
  return publicPacket;
}

/**
 * Extract AES-256-GCM encrypted clinical Phenopacket hex payload from a public cohort Phenopacket, or null if absent.
 */
export function extractEncryptedPhenopacketHex(phenopacket) {
  const refs = Array.isArray(phenopacket?.metaData?.externalReferences)
    ? phenopacket.metaData.externalReferences
    : [];
  for (const ref of refs) {
    if (ref && typeof ref === "object" && ref.id === "GENOCHAIN_ENCRYPTED_PHENOPACKET_V2" && typeof ref.description === "string") {
      const m = ref.description.trim().match(/^AES-256-GCM:([0-9a-fA-F]+)$/);
      if (m && m[1].length >= 56 && m[1].length % 2 === 0) {
        return m[1].toLowerCase();
      }
    }
  }
  return null;
}

/**
 * Validate that a Phenopacket object satisfies strict GA4GH Phenopackets v2 Protobuf requirements
 * @param {Object} phenopacket
 * @param {{ allowLegacyDiagnosis?: boolean }} [options]
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validatePhenopacketSchema(phenopacket, options = {}) {
  const allowLegacyDiagnosis = options?.allowLegacyDiagnosis === true;
  const errors = [];
  if (!phenopacket || typeof phenopacket !== "object") {
    return { valid: false, errors: ["Phenopacket is null or undefined"] };
  }
  if ("schemaVersion" in phenopacket) {
    errors.push("Non-standard top-level 'schemaVersion' is forbidden in GA4GH Phenopackets v2 (use metaData.phenopacketSchemaVersion)");
  }
  const metaSchemaVer = phenopacket.metaData?.phenopacketSchemaVersion;
  if (metaSchemaVer !== "2.0.0" && metaSchemaVer !== "2.0") {
    errors.push("Missing or invalid metaData.phenopacketSchemaVersion (expected 2.0.0)");
  }
  if (!phenopacket.id) {
    errors.push("Missing required field: id");
  }
  if (!phenopacket.subject || !phenopacket.subject.id) {
    errors.push("Missing required subject or subject.id");
  }
  if (phenopacket.subject && phenopacket.subject.sex !== undefined) {
    if (typeof phenopacket.subject.sex !== "string" || !VALID_GA4GH_SEX_ENUMS.has(phenopacket.subject.sex)) {
      errors.push(
        `Invalid GA4GH subject.sex enum '${String(phenopacket.subject.sex)}' (expected UNKNOWN_SEX, FEMALE, MALE, or OTHER_SEX)`
      );
    }
  }
  if (phenopacket.subject && "ancestry" in phenopacket.subject) {
    errors.push("Individual subject must not contain non-standard 'ancestry' property");
  }
  if (phenopacket.subject && "bloodGroup" in phenopacket.subject) {
    errors.push("Individual subject must not contain non-standard 'bloodGroup' property (use measurements LOINC:882-1)");
  }
  if (!Array.isArray(phenopacket.phenotypicFeatures)) {
    errors.push("phenotypicFeatures must be an array");
  }
  if (!phenopacket.metaData || !Array.isArray(phenopacket.metaData.resources)) {
    errors.push("metaData with resources array is required");
  }
  if (Array.isArray(phenopacket.files)) {
    for (let fIdx = 0; fIdx < phenopacket.files.length; fIdx++) {
      const f = phenopacket.files[fIdx];
      if (!f || typeof f !== "object") {
        errors.push(`files[${fIdx}] must be an object`);
        continue;
      }
      if (typeof f.uri !== "string" || !/^(?:(?:ipfs|https?):\/\/\S+|urn:[A-Za-z0-9][A-Za-z0-9-]{0,31}:\S+)$/i.test(f.uri.trim())) {
        errors.push(`files[${fIdx}].uri is missing or uses an invalid URI scheme ('${String(f.uri ?? "")}')`);
      }
      if (f?.fileAttributes && typeof f.fileAttributes === "object") {
        for (const [k, v] of Object.entries(f.fileAttributes)) {
          if (typeof v !== "string") {
            errors.push(`files[].fileAttributes.${k} must be a string (Protobuf map<string, string>)`);
            continue;
          }
          // PRIV-05: Validate ACMG enum inside GenoChain Layer-2 fileAttributes
          if (k === "acmgClassification" || /^variant\d+_acmgClassification$/.test(k)) {
            const acmgVal = v.trim();
            if (acmgVal && (acmgVal === "PATHOGENIC" || acmgVal === "LIKELY_PATHOGENIC" || hasProhibitedClinicalTerm(acmgVal))) {
              errors.push(`INV-11 prohibited pathological ACMG classification in files[${fIdx}].fileAttributes.${k}: ${acmgVal}`);
            } else if (acmgVal && !VALID_ACMG_CLASSIFICATIONS.has(acmgVal)) {
              errors.push(`Invalid GA4GH ACMG classification enum in files[${fIdx}].fileAttributes.${k}: ${acmgVal}`);
            }
          }
        }
      }
    }
  }
  if (Array.isArray(phenopacket.interpretations)) {
    for (let iIdx = 0; iIdx < phenopacket.interpretations.length; iIdx++) {
      const interp = phenopacket.interpretations[iIdx];
      // PRIV-05: GA4GH Phenopacket v2 Diagnosis requires a valid disease OntologyClass
      if (interp && typeof interp === "object" && "diagnosis" in interp && interp.diagnosis !== undefined) {
        if (!interp.diagnosis || typeof interp.diagnosis !== "object") {
          errors.push(`interpretations[${iIdx}].diagnosis must be an object`);
        } else {
          const diagDiseaseId = String(interp.diagnosis?.disease?.id || "").trim();
          if (!diagDiseaseId) {
            errors.push(`interpretations[${iIdx}].diagnosis is missing required disease.id`);
          }
        }
      }
      const gis = interp?.diagnosis?.genomicInterpretations || [];
      for (const gi of gis) {
        if (!gi?.subjectOrBiosampleId) {
          errors.push("genomicInterpretations[] entry missing required subjectOrBiosampleId");
        }
        if ("status" in (gi || {})) {
          errors.push("genomicInterpretations[] uses non-standard 'status' (use GA4GH v2 'interpretationStatus')");
        }
        const validInterpStatuses = new Set(["UNKNOWN_STATUS", "REJECTED", "CANDIDATE", "CONTRIBUTORY"]);
        if (gi?.interpretationStatus === "CAUSATIVE" || hasProhibitedClinicalTerm(gi?.interpretationStatus)) {
          errors.push(`INV-11 prohibited pathological interpretationStatus: ${gi?.interpretationStatus}`);
        } else if (!gi?.interpretationStatus || !validInterpStatuses.has(gi.interpretationStatus)) {
          errors.push(`Invalid or missing GA4GH interpretationStatus: ${gi?.interpretationStatus}`);
        }
        const acmg = gi?.variantInterpretation?.acmgPathogenicityClassification;
        if (acmg && (acmg === "PATHOGENIC" || acmg === "LIKELY_PATHOGENIC" || hasProhibitedClinicalTerm(acmg))) {
          errors.push(`INV-11 prohibited pathological ACMG classification: ${acmg}`);
        } else if (acmg && !VALID_ACMG_CLASSIFICATIONS.has(acmg)) {
          errors.push(`Invalid GA4GH ACMG classification enum: ${acmg}`);
        }
      }
    }
  }

  // SW-V7-S5-L01 / TW-V8-S5-L01 / INV-11: Recursively enforce prohibited pathological clinical terms & CURIEs
  // across the entire Phenopacket document tree with cycle guards and FAIL-CLOSED nesting depth > 24 rejection.
  collectProhibitedTreeErrors(phenopacket, "", errors);

  // Validate that every emitted ontology CURIE prefix is declared in metaData.resources
  if (phenopacket.metaData && Array.isArray(phenopacket.metaData.resources)) {
    const declaredPrefixes = new Set();
    for (const res of phenopacket.metaData.resources) {
      if (res && typeof res.namespacePrefix === "string" && res.namespacePrefix.trim()) {
        declaredPrefixes.add(res.namespacePrefix.trim().toLowerCase());
      }
      if (res && typeof res.id === "string" && res.id.trim()) {
        declaredPrefixes.add(res.id.trim().toLowerCase());
      }
    }
    const NON_ONTOLOGY_SCHEMES = new Set(["http", "https", "ipfs", "urn", "file", "ftp", "data"]);
    const STRICT_CURIE_PATTERNS = {
      hgnc: /^HGNC:\d+$/,
      hp: /^HP:\d{7}$/,
      mondo: /^MONDO:\d{7}$/,
      so: /^SO:\d{7}$/,
      geno: /^GENO:\d{7}$/,
      hancestro: /^HANCESTRO:\d{4}$/,
      ncbitaxon: /^NCBITaxon:\d+$/,
    };
    const checkCurie = (curieVal, fieldPath) => {
      if (typeof curieVal !== "string") return;
      const trimmed = curieVal.trim();
      const m = trimmed.match(/^([A-Za-z][A-Za-z0-9_-]*):(.+)$/);
      if (!m) {
        if (trimmed.length > 0) {
          errors.push(`Malformed ontology CURIE '${trimmed}' in ${fieldPath}`);
        }
        return;
      }
      const prefix = m[1];
      const prefixLower = prefix.toLowerCase();
      if (NON_ONTOLOGY_SCHEMES.has(prefixLower)) return;
      if (!declaredPrefixes.has(prefixLower)) {
        errors.push(`Undeclared ontology CURIE prefix '${prefix}' in ${fieldPath} ('${trimmed}') is missing from metaData.resources`);
      }
      const strictRe = STRICT_CURIE_PATTERNS[prefixLower];
      if (strictRe && !strictRe.test(trimmed)) {
        errors.push(`Invalid ${prefix} CURIE format in ${fieldPath} ('${trimmed}')`);
      }
    };
    checkCurie(phenopacket.subject?.taxonomy?.id, "subject.taxonomy.id");
    if (Array.isArray(phenopacket.files)) {
      phenopacket.files.forEach((f, fIdx) => {
        if (!f?.fileAttributes || typeof f.fileAttributes !== "object") return;
        for (const [k, v] of Object.entries(f.fileAttributes)) {
          if (typeof v !== "string" || !v.trim()) continue;
          if (k === "hgncId" || /^variant\d+_hgncId$/.test(k)) {
            checkCurie(v, `files[${fIdx}].fileAttributes.${k}`);
            if (!/^HGNC:\d+$/.test(v.trim())) {
              errors.push(`Invalid HGNC CURIE format in files[${fIdx}].fileAttributes.${k} ('${v.trim()}')`);
            }
          } else if (k === "allelicStateId" || /^variant\d+_allelicStateId$/.test(k)) {
            checkCurie(v, `files[${fIdx}].fileAttributes.${k}`);
            if (!/^GENO:\d{7}$/.test(v.trim())) {
              errors.push(`Invalid GENO CURIE format in files[${fIdx}].fileAttributes.${k} ('${v.trim()}')`);
            }
          }
        }
      });
    }
    if (Array.isArray(phenopacket.measurements)) {
      phenopacket.measurements.forEach((m, idx) => {
        checkCurie(m?.assay?.id, `measurements[${idx}].assay.id`);
        checkCurie(m?.value?.ontologyClass?.id, `measurements[${idx}].value.ontologyClass.id`);
      });
    }
    if (Array.isArray(phenopacket.phenotypicFeatures)) {
      phenopacket.phenotypicFeatures.forEach((pf, idx) => {
        checkCurie(pf?.type?.id, `phenotypicFeatures[${idx}].type.id`);
        if (/^SO:/i.test(String(pf?.type?.id || "").trim())) {
          errors.push(
            `Invalid ontology namespace 'SO' in phenotypicFeatures[${idx}].type.id ('${pf.type.id}'): Sequence Ontology variant codes must not be used as HPO phenotypicFeatures`
          );
        }
      });
    }
    if (Array.isArray(phenopacket.diseases)) {
      phenopacket.diseases.forEach((d, idx) => {
        const dId = String(d?.term?.id || "").trim();
        checkCurie(dId, `diseases[${idx}].term.id`);
        if (/^SO:/i.test(dId)) {
          errors.push(
            `Invalid ontology namespace 'SO' in diseases[${idx}].term.id ('${dId}'): Sequence Ontology variant codes must not be placed in diseases[]`
          );
        } else if (!allowLegacyDiagnosis && /^HP:/i.test(dId)) {
          errors.push(
            `Invalid ontology namespace 'HP' in diseases[${idx}].term.id ('${dId}'): HPO phenotype terms belong in phenotypicFeatures[], not diseases[]`
          );
        } else if (!allowLegacyDiagnosis && /^MONDO:0000001$/i.test(dId)) {
          errors.push(
            `Placeholder root term 'MONDO:0000001' is forbidden in diseases[${idx}].term.id (omit diseases[] when no confirmed clinical diagnosis exists)`
          );
        }
      });
    }
    if (Array.isArray(phenopacket.interpretations)) {
      phenopacket.interpretations.forEach((interp, iIdx) => {
        const diagDiseaseId = String(interp?.diagnosis?.disease?.id || "").trim();
        if (diagDiseaseId) {
          checkCurie(diagDiseaseId, `interpretations[${iIdx}].diagnosis.disease.id`);
          if (/^SO:/i.test(diagDiseaseId)) {
            errors.push(
              `Invalid ontology namespace 'SO' in interpretations[${iIdx}].diagnosis.disease.id ('${diagDiseaseId}')`
            );
          } else if (!allowLegacyDiagnosis && /^HP:/i.test(diagDiseaseId)) {
            errors.push(
              `Invalid ontology namespace 'HP' in interpretations[${iIdx}].diagnosis.disease.id ('${diagDiseaseId}'): HPO phenotype terms belong in phenotypicFeatures[], not diagnosis.disease`
            );
          } else if (!allowLegacyDiagnosis && /^MONDO:0000001$/i.test(diagDiseaseId)) {
            errors.push(
              `Placeholder root term 'MONDO:0000001' is forbidden in interpretations[${iIdx}].diagnosis.disease.id (omit diagnosis when no confirmed clinical diagnosis exists)`
            );
          }
        }
        const gis = interp?.diagnosis?.genomicInterpretations || [];
        gis.forEach((gi, gIdx) => {
          const vd = gi?.variantInterpretation?.variationDescriptor;
          checkCurie(vd?.geneContext?.valueId, `interpretations[${iIdx}].diagnosis.genomicInterpretations[${gIdx}].geneContext.valueId`);
          checkCurie(vd?.allelicState?.id, `interpretations[${iIdx}].diagnosis.genomicInterpretations[${gIdx}].allelicState.id`);
        });
      });
    }
  }

  return {
    valid: errors.length === 0,
    errors: errors,
  };
}

export const buildPhenopacketJson = buildPhenopacket;
