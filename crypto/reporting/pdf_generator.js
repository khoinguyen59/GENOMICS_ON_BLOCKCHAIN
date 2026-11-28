/**
 * @file pdf_generator.js
 * @description ISO 32000 / PDF-1.4 clinical genomic summary report binary byte generator with XRef table.
 * @module crypto/reporting/pdf_generator
 */

function safeToString(val) {
  if (val === null || val === undefined) return "";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean" || typeof val === "bigint") {
    return String(val);
  }
  try {
    return String(val);
  } catch {
    return "";
  }
}

/**
 * Cleanly normalize Vietnamese diacritics and special characters to their
 * clean Latin equivalents for standard PDF-1.4 Type1 / Helvetica font rendering,
 * eliminating corrupt UTF-8 multi-byte mojibake, CR/LF stream injection, and broken escape sequences.
 * Preserves falsy numeric values such as 0 (F40) and safely handles null-prototype objects (SW-V8-S5-L04).
 * @param {string|number} str
 * @returns {string}
 */
export function normalizeVietnameseText(str) {
  if (str === null || str === undefined) return "";
  return safeToString(str)
    .replace(/\u2014/g, "--")
    .replace(/\u2013/g, "-")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[đĐ]/g, (c) => (c === "đ" ? "d" : "D"))
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ")
    .replace(/[^\x20-\x7E\xA0-\xFF]/g, " ");
}

/**
 * Escape string for PDF literal text formatting with full UTF-8 / Vietnamese / CR-LF protection.
 * Preserves falsy numeric values such as 0 (F40).
 * @param {string|number} str 
 * @returns {string}
 */
export function escapePdfLiteral(str) {
  if (str === null || str === undefined) return "";
  const normalized = normalizeVietnameseText(str);
  return normalized
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

/**
 * Conservative Type1 Helvetica string width estimator in PDF points (1/72 in)
 * for MediaBox [0 0 612 792] line-wrapping (50pt left/right margins => 512pt usable width).
 * Uses AFM-safe upper bounds (e.g. '@' = 1.02 em, 'W' = 0.96 em) so even worst-case strings stay <= 512pt.
 * @param {string} text Normalized unescaped text
 * @param {number} [fontSize=11]
 * @returns {number}
 */
export function estimateHelveticaLineWidthPt(text, fontSize = 11) {
  const s = safeToString(text);
  let emUnits = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if ("ilI1.,:;!|' ".includes(ch)) emUnits += 0.30;
    else if ("fjrt()[]{}-/\\".includes(ch)) emUnits += 0.38;
    else if (ch === "@") emUnits += 1.02;
    else if (ch === "W") emUnits += 0.96;
    else if ("Mmw#%&".includes(ch)) emUnits += 0.90;
    else if (ch >= "A" && ch <= "Z") emUnits += 0.72;
    else if (ch >= "0" && ch <= "9") emUnits += 0.58;
    else emUnits += 0.58;
  }
  return emUnits * fontSize;
}

/**
 * Wrap normalized text cleanly onto lines strictly fitting within `maxWidthPt` (<= 512pt for MediaBox 612pt),
 * hard-breaking uninterrupted >=90-char tokens so no text ever clips past the page margin (F40 / Gate 19).
 * @param {string} text
 * @param {number} [fontSize=11]
 * @param {number} [maxWidthPt=496]
 * @returns {string[]}
 */
export function wrapPdfTextLines(text, fontSize = 11, maxWidthPt = 496) {
  const clean = normalizeVietnameseText(text).replace(/\s+/g, " ").trim();
  if (!clean) return [""];
  const words = clean.split(" ");
  const lines = [];
  let current = "";

  const pushHardBrokenToken = (token) => {
    let chunk = "";
    for (let i = 0; i < token.length; i++) {
      const next = chunk + token[i];
      if (chunk && estimateHelveticaLineWidthPt(next, fontSize) > maxWidthPt) {
        lines.push(chunk);
        chunk = token[i];
      } else {
        chunk = next;
      }
    }
    return chunk;
  };

  for (const word of words) {
    if (!current) {
      if (estimateHelveticaLineWidthPt(word, fontSize) <= maxWidthPt) {
        current = word;
      } else {
        current = pushHardBrokenToken(word);
      }
      continue;
    }
    const candidate = `${current} ${word}`;
    if (estimateHelveticaLineWidthPt(candidate, fontSize) <= maxWidthPt) {
      current = candidate;
    } else {
      lines.push(current);
      if (estimateHelveticaLineWidthPt(word, fontSize) <= maxWidthPt) {
        current = word;
      } else {
        current = pushHardBrokenToken(word);
      }
    }
  }
  if (current) lines.push(current);
  return lines;
}

function resolveCohortInterpretationBullets(rawInfo = {}) {
  const { gene, disease, variant } = rawInfo && typeof rawInfo === "object" ? rawInfo : {};
  const context = `${safeToString(gene)} ${safeToString(disease)} ${safeToString(variant)}`.toLowerCase();

  if (/\b(fastq|novaseq|wgs\s*reads|sequencing\s*read|srr\d+)\b/.test(context)) {
    const rawQual = safeToString(rawInfo?.qualityProfile || rawInfo?.phredScore).trim();
    const qualClause = rawQual
      ? `FASTQ format, ${rawQual}`
      : "FASTQ format, quality metrics not supplied";
    return [
      `1. High-throughput short-read sequencing dataset (${qualClause}).`,
      "2. Raw sequencing reads prepared for reference alignment, QC, and population genomics research.",
      "3. Sequencing data is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(fasta|chrm|nc_012920|mitochondrial|contig)\b/.test(context)) {
    return [
      "1. Reference nucleotide sequence assembly (FASTA format, GRCh38 / RefSeq benchmark standard).",
      "2. Structural reference contig suitable for read alignment and comparative sequence analysis.",
      "3. Sequence payload is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(herc2|oca2|rs12913832|eye\s*color|pigment|melanin)\b/.test(context)) {
    return [
      "1. Non-pathological regulatory polymorphism catalogued in dbSNP / 1000 Genomes reference panels.",
      "2. Intronic enhancer locus associated with human iris and melanin pigmentation variation.",
      "3. Sequencing data is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(actn3|rs1815739|r577x|muscle|sprint)\b/.test(context)) {
    return [
      "1. Non-pathological structural gene polymorphism catalogued in dbSNP / population genomics panels.",
      "2. Alpha-actinin-3 (ACTN3) locus associated with fast-twitch skeletal muscle fiber composition.",
      "3. Sequencing data is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(tas2r38|rs713598|bitter|ptc|taste)\b/.test(context)) {
    return [
      "1. Non-pathological sensory receptor polymorphism catalogued in dbSNP / population panels.",
      "2. Taste receptor TAS2R38 locus associated with phenylthiocarbamide (PTC) bitter taste perception.",
      "3. Sequencing data is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(edar|rs3827760|val370ala|hair\s*thick)\b/.test(context)) {
    return [
      "1. Non-pathological adaptive missense polymorphism catalogued in East Asian population panels.",
      "2. Ectodysplasin A receptor (EDAR) locus associated with hair shaft thickness and dental morphology.",
      "3. Sequencing data is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(abcc11|rs17822931|earwax|cerumen|apocrine)\b/.test(context)) {
    return [
      "1. Non-pathological missense polymorphism catalogued in East Asian / global reference panels.",
      "2. ABCC11 transporter locus associated with human cerumen (earwax) type and apocrine traits.",
      "3. Sequencing data is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(na12878|giab|samtools|bcftools|multi-sample|benchmark|callset)\b/.test(context)) {
    return [
      "1. Multi-locus germline reference benchmark callset (NIST GIAB / SAMtools / 1000 Genomes).",
      "2. Standard truth-set variants for bioinformatics pipeline validation and benchmarking.",
      "3. Variant callset is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  if (/\b(aldh2|adh1b|rs671|lct|mcm6|rs4988235|cyp1a2|rs762551|cyp2c19|alcohol|lactase|caffeine)\b/.test(context)) {
    return [
      "1. Non-pathological molecular variant catalogued in 1000 Genomes Project & dbSNP benchmark.",
      "2. Functional metabolic / pharmacogenomic polymorphism associated with enzyme activity.",
      "3. Sequencing data is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
    ];
  }
  return [
    "1. Non-pathological molecular genomic record structured under GA4GH Phenopackets v2 standards.",
    "2. Annotated population/reference genomic locus prepared for privacy-preserving cohort research.",
    "3. Genomic payload is client-side encrypted with AES-256-GCM and pinned to private IPFS.",
  ];
}

/**
 * Encode a normalized PDF string directly into single-byte /WinAnsiEncoding bytes
 * (code points 0x00..0xFF map 1:1 to single bytes; any code point > 0xFF maps to 0x20),
 * avoiding 2-byte UTF-8 mojibake for \xA0-\xFF characters inside PDF-1.4 Type1 streams.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function encodeWinAnsiBytes(str) {
  const text = safeToString(str);
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    bytes[i] = code <= 0xff ? code : 0x20;
  }
  return bytes;
}

/**
 * Generate a valid, renderable PDF 1.4 clinical genomic summary report
 * with cohort-accurate molecular annotations and MediaBox [0 0 612 792] (<= 512pt) line wrapping.
 * @param {Object} params
 * @param {string|number} [params.subjectId="1000G_KHV_01"] Patient pseudonym
 * @param {string|number} [params.disease="1000 Genomes Project - Population Genomic Variation (KHV Cohort)"] Indication or condition
 * @param {string|number} [params.gene="ALDH2"] Analyzed gene
 * @param {string|number} [params.variant="rs671 (c.1510G>A, p.Glu504Lys)"] Benign/functional variant notation
 * @param {string|number} [params.date] Report issue date
 * @param {string} [params.fontName="Helvetica"] Base Type1 font name
 * @returns {Uint8Array} Valid ISO 32000 / PDF-1.4 binary bytes
 */
export function generateClinicalPdfReport(rawParams = {}) {
  const params = rawParams && typeof rawParams === "object" && !Array.isArray(rawParams) ? rawParams : {};
  const {
    subjectId = "1000G_KHV_01",
    disease = "1000 Genomes Project - Population Genomic Variation (KHV Cohort)",
    gene = "ALDH2",
    variant = "rs671 (c.1510G>A, p.Glu504Lys)",
    date = new Date().toISOString().split("T")[0],
    fontName = "Helvetica",
  } = params;
  const safeFontName = safeToString(fontName || "Helvetica").replace(/[^A-Za-z0-9-]/g, "") || "Helvetica";
  const maxWidthPt = 496; // Strictly <= 512pt usable width inside MediaBox [0 0 612 792] (50pt L/R margins)

  const ops = [
    "BT",
    "/F1 16 Tf",
    "50 740 Td",
    "(MOLECULAR GENOMICS & BIO-INFORMATICS SUMMARY) Tj",
  ];
  let cursorY = 740;
  const emitWrapped = (rawText, fontSize, gapBefore = 16, lineStep = 14) => {
    const lines = wrapPdfTextLines(rawText, fontSize, maxWidthPt);
    ops.push(`/F1 ${fontSize} Tf`);
    for (let i = 0; i < lines.length; i++) {
      const step = i === 0 ? gapBefore : lineStep;
      if (cursorY - step < 48) break;
      cursorY -= step;
      ops.push(`0 -${step} Td`);
      ops.push(`(${escapePdfLiteral(lines[i])}) Tj`);
    }
  };

  emitWrapped(`Report Date: ${safeToString(date)}`, 11, 28, 15);
  emitWrapped(`Sample Pseudonym ID: ${safeToString(subjectId)}`, 11, 18, 15);
  emitWrapped(`Genomic Cohort / Trait: ${safeToString(disease)}`, 11, 18, 15);
  emitWrapped(`Target Locus / Gene: ${safeToString(gene)}`, 11, 18, 15);
  emitWrapped(`Identified Molecular Variant: ${safeToString(variant)}`, 11, 18, 15);

  emitWrapped("MOLECULAR INTERPRETATION & ANNOTATION:", 12, 26, 16);
  const bullets = resolveCohortInterpretationBullets({
    gene,
    disease,
    variant,
    qualityProfile: params.qualityProfile,
    phredScore: params.phredScore,
  });
  for (let idx = 0; idx < bullets.length; idx++) {
    emitWrapped(bullets[idx], 10, idx === 0 ? 18 : 16, 14);
  }

  emitWrapped("Integrity Verification: SHA-256 Authenticated Ciphertext on EVM Blockchain", 9, 26, 13);
  ops.push("ET");
  const content = ops.join("\n");

  const getByteLen = (str) => encodeWinAnsiBytes(str).length;
  const streamBytes = encodeWinAnsiBytes(content);

  const obj1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
  const obj2 = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
  const obj3 =
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n";
  const obj4 = `4 0 obj\n<< /Length ${streamBytes.length} >>\nstream\n${content}\nendstream\nendobj\n`;
  const obj5 = `5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /${safeFontName} /Encoding /WinAnsiEncoding >>\nendobj\n`;

  const header = "%PDF-1.4\n";
  const offset1 = getByteLen(header);
  const offset2 = offset1 + getByteLen(obj1);
  const offset3 = offset2 + getByteLen(obj2);
  const offset4 = offset3 + getByteLen(obj3);
  const offset5 = offset4 + getByteLen(obj4);
  const xrefOffset = offset5 + getByteLen(obj5);

  const pad = (n) => n.toString().padStart(10, "0");
  const xref = [
    "xref",
    "0 6",
    "0000000000 65535 f ",
    `${pad(offset1)} 00000 n `,
    `${pad(offset2)} 00000 n `,
    `${pad(offset3)} 00000 n `,
    `${pad(offset4)} 00000 n `,
    `${pad(offset5)} 00000 n `,
  ].join("\n");

  const trailer = `\ntrailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  const fullPdf = header + obj1 + obj2 + obj3 + obj4 + obj5 + xref + trailer;
  return encodeWinAnsiBytes(fullPdf);
}
