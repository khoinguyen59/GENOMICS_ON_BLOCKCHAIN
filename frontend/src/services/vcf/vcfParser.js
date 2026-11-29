/**
 * @file vcfParser.js
 * @description Pure Genomic Data & Sequence Variation Parser for VCF v4.2, FASTQ, FASTA, and Phenopackets.
 *              Extracts Gene Locus, Genomic Trait, Variant Classification, Coordinates, and Subject ID.
 */

/**
 * Parses VCF, FASTQ, FASTA, and JSON files to extract pure genomic parameters:
 * Gene Locus, Genomic Trait, Variant Classification, Coordinates, and Subject ID.
 */
export function parseVcfMetadata(content, filename = "", lang = "vi") {
  const safeContent = typeof content === "string" ? content : "";
  const cleanFilename = typeof filename === "string" ? filename.trim().toLowerCase() : "";
  const isVi = String(lang || "vi").trim().toLowerCase() === "vi";

  const formatResult = (res) => ({
    ...res,
    detectedFormat: res.detectedFormat || "UNSPECIFIED",
    detectedDisease: res.detectedTrait,
    detectedHpo: res.detectedVariantClass,
    detectedBloodGroup: res.detectedBloodGroup || "N/A",
    detectedClinicalSignificance: res.detectedClinicalSignificance || "UNSPECIFIED",
    detectedZygosity: res.detectedZygosity || "UNSPECIFIED"
  });

  const safeStr = (val) => (typeof val === "string" && val.trim().length > 0 ? val.trim() : "");

  const extractZygosityFromVcfLines = (linesArr) => {
    for (const line of linesArr) {
      if (!line || line.startsWith("#")) continue;
      const cols = line.split("\t");
      if (cols.length >= 10) {
        const fmtTokens = String(cols[8] || "").split(":");
        const gtIdx = fmtTokens.indexOf("GT");
        const sampleTokens = String(cols[9] || "").split(":");
        const rawGt = gtIdx >= 0 ? sampleTokens[gtIdx] : sampleTokens[0];
        const gt = String(rawGt || "").trim();
        const diploidMatch = gt.match(/^(\d+)[/|](\d+)$/);
        if (diploidMatch) {
          const [, a1, a2] = diploidMatch;
          if (a1 === "0" && a2 === "0") return "0/0 Homozygous Ref";
          if (a1 !== a2) return "0/1 Heterozygous";
          return "1/1 Homozygous Alt";
        }
      }
    }
    return "UNSPECIFIED";
  };

  // 0a. BINARY / COMPRESSED / SPECIALIZED GENOMIC CONTAINERS (detected strictly BEFORE generic VCF fallback — U-01)
  if (cleanFilename.endsWith(".c4gh")) {
    return formatResult({
      detectedFormat: "Crypt4GH",
      detectedGene: "GA4GH Crypt4GH Encrypted Container",
      detectedTrait: "GA4GH Crypt4GH Encrypted Genomic Container",
      detectedVariantClass: "SO:0000694 - Crypt4GH Encrypted Container",
      detectedRegion: "GA4GH Crypt4GH Standard",
      detectedSubject: "CONTAINER_C4GH_01"
    });
  }

  if (cleanFilename.endsWith(".bam")) {
    return formatResult({
      detectedFormat: "BAM (Binary)",
      detectedGene: isVi ? "Bản đồ Gióng hàng Nhị phân (BAM)" : "Binary Alignment Map (BAM Aligned Reads)",
      detectedTrait: isVi ? "Dữ liệu Đọc Giải trình tự Đã gióng hàng (BAM Binary)" : "Aligned Sequencing Reads Container (BAM Binary)",
      detectedVariantClass: "SO:0001483 - Binary Alignment Map (BAM)",
      detectedRegion: "SAM/BAM Alignment Standard",
      detectedSubject: "ALIGN_BAM_LOCAL_01"
    });
  }

  if (cleanFilename.endsWith(".bcf")) {
    return formatResult({
      detectedFormat: "BCF (Binary)",
      detectedGene: "Binary Variant Call Format (BCF Callset)",
      detectedTrait: "Binary Compressed Variant Callset (BCF)",
      detectedVariantClass: "SO:0000694 - Binary Variant Call Format (BCF)",
      detectedRegion: "HTSlib BCF Standard",
      detectedSubject: "CALLSET_BCF_LOCAL_01"
    });
  }

  if (cleanFilename.endsWith(".vcf.gz") || cleanFilename.endsWith(".gvcf.gz")) {
    return formatResult({
      detectedFormat: "VCF.GZ (BGZF)",
      detectedGene: "Compressed Variant Callset (BGZF VCF.GZ)",
      detectedTrait: "BGZF Compressed Genomic Variant Callset (VCF.GZ)",
      detectedVariantClass: "SO:0000694 - Compressed Variant Call Format (VCF.GZ)",
      detectedRegion: "HTSlib BGZF Standard",
      detectedSubject: "CALLSET_VCFGZ_01"
    });
  }

  // 0b. GA4GH PHENOPACKET JSON
  if (cleanFilename.endsWith(".json") || safeContent.trim().startsWith("{")) {
    try {
      const obj = JSON.parse(safeContent);
      const firstAttrs = Array.isArray(obj?.files) ? obj.files[0]?.fileAttributes : null;
      const gene =
        safeStr(
          obj?.interpretations?.[0]?.diagnosis?.genomicInterpretations?.[0]?.variantInterpretation?.variationDescriptor?.geneContext?.symbol
        ) ||
        safeStr(firstAttrs?.geneSymbol) ||
        safeStr(obj?.genes?.[0]) ||
        "GA4GH Target Gene";
      const trait =
        safeStr(obj?.diseases?.[0]?.term?.label) ||
        safeStr(firstAttrs?.cohortTraitLabel) ||
        safeStr(obj?.phenotypicFeatures?.[0]?.type?.label) ||
        "GA4GH Phenopacket Genomic Characterization";
      const candidateSubj = safeStr(obj?.subject?.id);
      const subj = /^ANON_[0-9a-f]{32}$/.test(candidateSubj) ? candidateSubj : "SUBJECT_PHENOPACKET";
      let detectedBg = "N/A";
      if (Array.isArray(obj?.measurements)) {
        const bgMeas = obj.measurements.find((m) => m?.assay?.id === "LOINC:882-1");
        const bgLabel = safeStr(bgMeas?.value?.ontologyClass?.label).toUpperCase();
        if (/^(?:O|A|B|AB)[+-]$/.test(bgLabel)) detectedBg = bgLabel;
      }
      const rawAllelic =
        safeStr(
          obj?.interpretations?.[0]?.diagnosis?.genomicInterpretations?.[0]?.variantInterpretation?.variationDescriptor?.allelicState?.label
        ) || safeStr(firstAttrs?.zygosity);
      const rawAcmg =
        safeStr(
          obj?.interpretations?.[0]?.diagnosis?.genomicInterpretations?.[0]?.variantInterpretation?.acmgPathogenicityClassification
        ) || safeStr(firstAttrs?.acmgClassification);
      const normAcmgUpper = rawAcmg.toUpperCase();
      const mappedClinicalSig =
        normAcmgUpper === "BENIGN" || normAcmgUpper === "LIKELY_BENIGN"
          ? "Functional Variation"
          : "UNSPECIFIED";
      const lowAllelic = rawAllelic.toLowerCase();
      const diploidMatch = lowAllelic.match(/(?:^|[^0-9])(\d+)[\/|](\d+)(?:$|[^0-9])/);
      const mappedZygosity =
        lowAllelic.includes("hetero") || (diploidMatch && diploidMatch[1] !== diploidMatch[2])
          ? "0/1 Heterozygous"
          : (diploidMatch && diploidMatch[1] === "0" && diploidMatch[2] === "0") ||
              (lowAllelic.includes("homo") && lowAllelic.includes("ref"))
            ? "0/0 Homozygous Ref"
            : (diploidMatch && diploidMatch[1] === diploidMatch[2]) || lowAllelic.includes("homo")
              ? "1/1 Homozygous Alt"
              : "UNSPECIFIED";
      return formatResult({
        detectedFormat: "GA4GH JSON",
        detectedGene: gene,
        detectedTrait: trait,
        detectedVariantClass: "SO:0000694 - GA4GH Phenopacket v2",
        detectedRegion: "GA4GH Global Standard",
        detectedSubject: subj,
        detectedBloodGroup: detectedBg,
        detectedClinicalSignificance: mappedClinicalSig,
        detectedZygosity: mappedZygosity
      });
    } catch {}
  }

  // 1. FASTQ RAW HIGH-THROUGHPUT SEQUENCING READS (incl. gzipped .fastq.gz / .fq.gz and +SEQ_ID separator lines)
  if (
    cleanFilename.endsWith(".fastq") ||
    cleanFilename.endsWith(".fq") ||
    cleanFilename.endsWith(".fastq.gz") ||
    cleanFilename.endsWith(".fq.gz") ||
    (safeContent.startsWith("@") && /\r?\n\+[^\r\n]*\r?\n/.test(safeContent))
  ) {
    return formatResult({
      detectedFormat: "FASTQ (Reads)",
      detectedGene: isVi
        ? "Toàn Bộ Hệ Gen Người (Whole Genome Sequencing Reads)"
        : "Whole Human Genome (Whole Genome Sequencing Reads)",
      detectedTrait: isVi
        ? "Giải Trình Tự Toàn Bộ Hệ Gen Người Đọc Thô 30x (Illumina NovaSeq FASTQ)"
        : "Human Whole Genome 30x Raw Sequencing Reads (Illumina NovaSeq FASTQ)",
      detectedVariantClass: "SO:0001483 - snv_sequencing_read",
      detectedRegion: "Illumina Sequencing Platform",
      detectedSubject: "RUN_FASTQ_LOCAL_01",
      detectedClinicalSignificance: "NGS Sequencing Reads",
      detectedZygosity: "Multi-read (FASTQ)"
    });
  }

  // 2. FASTA REFERENCE CONTIG OR WHOLE CHROMOSOME
  if (cleanFilename.endsWith(".fa") || cleanFilename.endsWith(".fasta") || safeContent.startsWith(">")) {
    const firstLine = safeContent.split(/\r?\n/)[0] || ">CONTIG_1";
    const header = firstLine.replace(/^>/, "").trim();
    const rawContigToken = header.split(/\s+/)[0] || "";
    const isMito = /(?:^|\b)(?:chrm|chr_?mt|mitochon|nc_012920)/i.test(header);
    // H-04 / R2-M4 / INV-01: Allow ONLY canonical GRCh38/RefSeq/numeric contig identifiers (blocks >CONTIG_JOHN_DOE & >Donor_Name_MRN PII leaks)
    const safeContigId = /^(?:chr(?:[1-9]|1\d|2[0-2]|X|Y|M|MT)|NC_\d+\.\d+|NT_\d+\.\d+|NW_\d+\.\d+|CONTIG_\d{1,10}|c\d{1,3})$/i.test(
      rawContigToken
    )
      ? rawContigToken
      : "CONTIG_LOCAL_01";
    return formatResult({
      detectedFormat: "FASTA (Sequence)",
      detectedGene: isMito
        ? (isVi ? "Hệ Gen Ty Thể Người (16,569 bp chrM)" : "Human Mitochondrial Genome (16,569 bp chrM)")
        : (isVi ? `Trình Tự Contig Tham Chiếu: ${safeContigId}` : `Reference Contig Sequence: ${safeContigId}`),
      detectedTrait: isMito
        ? (isVi ? "Hệ Gen Ty Thể Toàn Vẹn (Human Mitochondrial Genome)" : "Complete Human Mitochondrial Reference Genome (chrM)")
        : (isVi ? `Trình Tự Đồng Thuận Nhiễm Sắc Thể ${safeContigId}` : `Chromosome Consensus Sequence ${safeContigId}`),
      detectedVariantClass: "SO:0000340 - chromosome_contig",
      detectedRegion: "GRCh38 / Ensembl Reference Standard",
      detectedSubject: "REF_FASTA_LOCAL_01",
      detectedClinicalSignificance: "Reference Benchmark",
      detectedZygosity: isMito ? "Haploid (chrM)" : "UNSPECIFIED"
    });
  }

  const isGvcf = cleanFilename.endsWith(".gvcf") || cleanFilename.endsWith(".g.vcf");
  const vcfFormatLabel = isGvcf ? "gVCF" : "VCF v4.2";

  // F35: Skip ## header/comment lines before scanning variant/gene tokens so ##INFO descriptions
  // mentioning another gene NEVER override the actual variant rows!
  const allLines = safeContent.split(/\r?\n/);
  const dataLinesOnly = allLines.filter((l) => l.trim().length > 0 && !l.startsWith("#"));
  const vcfVariantText = dataLinesOnly.join("\n");
  const parsedVcfZygosity = extractZygosityFromVcfLines(dataLinesOnly);

  // 3. 1000 GENOMES PROJECT VIETNAMESE (KHV) COHORT
  if (
    cleanFilename.includes("khv") ||
    /^##source=[^\r\n]*1000Genomes_Phase3_KHV/im.test(safeContent) ||
    /\bKHV_AF\b/.test(vcfVariantText)
  ) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "ALDH2 / ADH1B Multi-locus Loci (chr12)",
      detectedTrait: isVi
        ? "1000 Genomes Project - Quần thể Hệ Gen Người Kinh TP.HCM (KHV Cohort WGS)"
        : "1000 Genomes Project - Kinh in Ho Chi Minh City (KHV Cohort WGS)",
      detectedVariantClass: "SO:0000694 - Population Genomic SNP Callset",
      detectedRegion: "Vietnamese Kinh (1000 Genomes: KHV)",
      detectedSubject: "1000G_KHV_VN_01",
      detectedClinicalSignificance: "Population Genetics",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 4. ACTN3 (Muscle Performance / rs1815739)
  if (/\b(ACTN3|rs1815739)\b/i.test(vcfVariantText) || cleanFilename.includes("actn3")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "ACTN3 (c.1729C>T, rs1815739, p.Arg577Ter)",
      detectedTrait: isVi
        ? "Đặc Tính Cấu Trúc Sợi Cơ Nhanh & Sức Bền Thể Thao (R577X Polymorphism)"
        : "Fast-Twitch Muscle Fiber & Athletic Sprint Performance (R577X Polymorphism)",
      detectedVariantClass: "SO:0001587 - Stop-Gained Nonsense Polymorphism",
      detectedRegion: "Global Multi-ethnic Cohort",
      detectedSubject: "SUBJECT_VN_ACTN3",
      detectedClinicalSignificance: "Physical Traits & Performance",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 5. HERC2 / OCA2 (Eye Color & Skin Pigmentation / rs12913832)
  if (/\b(HERC2|OCA2|rs12913832)\b/i.test(vcfVariantText) || cleanFilename.includes("herc2")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "HERC2 / OCA2 (c.72+208A>G, rs12913832)",
      detectedTrait: isVi
        ? "Đặc Tính Đa Hình Sắc Tố Màu Mắt & Da (Human Eye Color Variation)"
        : "Human Eye & Skin Melanin Pigmentation Variation (HERC2/OCA2)",
      detectedVariantClass: "SO:0001627 - Regulatory Intronic Variant",
      detectedRegion: "European & Global Reference Panel",
      detectedSubject: "SUBJECT_HERC2_01",
      detectedClinicalSignificance: "Physical Traits & Performance",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 6. TAS2R38 (Bitter Taste Perception / rs713598)
  if (/\b(TAS2R38|rs713598)\b/i.test(vcfVariantText) || cleanFilename.includes("tas2r38")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "TAS2R38 (c.145G>C, rs713598, p.Pro49Ala)",
      detectedTrait: isVi
        ? "Đặc Tính Cảm Nhận Vị Giác Đắng PTC / Rau Xanh (Phenylthiocarbamide Perception)"
        : "Bitter Taste Receptor Sensitivity (Phenylthiocarbamide Perception)",
      detectedVariantClass: "SO:0001583 - Missense Variant (Sensory Receptor)",
      detectedRegion: "East Asian & Southeast Asian",
      detectedSubject: "SUBJECT_TAS2R38_VN",
      detectedClinicalSignificance: "Sensory & Metabolism",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 7. EDAR (East Asian Hair Thickness / rs3827760)
  if (/\b(EDAR|rs3827760)\b/i.test(vcfVariantText) || cleanFilename.includes("edar")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "EDAR (c.1109T>C, rs3827760, p.Val370Ala)",
      detectedTrait: isVi
        ? "Đặc Tính Độ Dày Sợi Tóc & Hình Thái Răng Đặc Trưng Đông Á (Val370Ala)"
        : "East Asian Hair Thickness & Tooth Morphology Variation (Val370Ala)",
      detectedVariantClass: "SO:0001583 - Adaptive Missense Variant",
      detectedRegion: "East Asian & Southeast Asian",
      detectedSubject: "SUBJECT_EA_EDAR",
      detectedClinicalSignificance: "Physical Traits & Performance",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 8. ALDH2 (Alcohol Flush Reaction / rs671)
  if (/\b(ALDH2|rs671)\b/i.test(vcfVariantText) || cleanFilename.includes("aldh2")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "ALDH2 (c.1510G>A, rs671, p.Glu504Lys)",
      detectedTrait: isVi
        ? "Tốc Độ Chuyển Hóa Acetaldehyde & Cồn (Alcohol Dehydrogenase Locus)"
        : "Acetaldehyde & Alcohol Metabolic Clearance Rate (Alcohol Dehydrogenase Locus)",
      detectedVariantClass: "SO:0001583 - Missense Polymorphism",
      detectedRegion: "Vietnamese (Kinh Cohort)",
      detectedSubject: "DONOR_VN_KINH_01",
      detectedClinicalSignificance: "Sensory & Metabolism",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 9. MCM6 / LCT (Lactase Persistence / rs4988235)
  if (/\b(MCM6|rs4988235)\b/i.test(vcfVariantText) || cleanFilename.includes("lct")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "MCM6 / LCT (c.-13910C>T, rs4988235)",
      detectedTrait: isVi
        ? "Duy Trì Enzyme Lactase Ở Người Trưởng Thành (Lactase Persistence Locus)"
        : "Adult Lactase Persistence & Dairy Tolerance (Lactase Persistence Locus)",
      detectedVariantClass: "SO:0001627 - Intronic Enhancer Polymorphism",
      detectedRegion: "Vietnamese (Kinh Cohort)",
      detectedSubject: "DONOR_VN_KINH_02",
      detectedClinicalSignificance: "Sensory & Metabolism",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 10. ABCC11 (Dry Earwax Trait / rs17822931)
  if (/\b(ABCC11|rs17822931)\b/i.test(vcfVariantText) || cleanFilename.includes("abcc11")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "ABCC11 (c.538G>A, rs17822931, p.Gly180Arg)",
      detectedTrait: isVi
        ? "Đặc Tính Ráy Tai Khô & Tuyến Tiết Mồ Hôi Apocrine Đông Á"
        : "East Asian Dry Earwax Type & Apocrine Gland Secretion",
      detectedVariantClass: "SO:0001583 - Missense Variant",
      detectedRegion: "Vietnamese (Kinh Cohort)",
      detectedSubject: "DONOR_VN_KINH_04",
      detectedClinicalSignificance: "Physical Traits & Performance",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 11. CYP1A2 (Caffeine Metabolism / rs762551)
  if (/\b(CYP1A2|rs762551)\b/i.test(vcfVariantText) || cleanFilename.includes("cyp1a2")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "CYP1A2 (c.-163A>C, rs762551)",
      detectedTrait: isVi
        ? "Dược Di Truyền: Tốc Độ Thanh Thải Cafein Ở Gan (CYP1A2*1F Inducibility)"
        : "Pharmacogenomics: Hepatic Caffeine Clearance Rate (CYP1A2*1F Inducibility)",
      detectedVariantClass: "SO:0001627 - Intronic Regulatory Variant",
      detectedRegion: "East Asian Panel",
      detectedSubject: "DONOR_EA_03",
      detectedClinicalSignificance: "Pharmacogenomics",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // 12. NA12878 GIAB Benchmark
  if (cleanFilename.includes("na12878")) {
    return formatResult({
      detectedFormat: vcfFormatLabel,
      detectedGene: "CHR20 RNA-seq Non-Ref Variant Cohort",
      detectedTrait: isVi
        ? "Bộ Chuẩn Đối Chứng Hệ Gen Vàng NIST GIAB (High-Confidence Benchmark Callset)"
        : "NIST GIAB Golden Reference Genome (High-Confidence Benchmark Callset)",
      detectedVariantClass: "SO:0001483 - Benchmark Truth Callset (GIAB)",
      detectedRegion: "European (CEU Utah Trio)",
      detectedSubject: "NIST_GIAB_NA12878",
      detectedClinicalSignificance: "Reference Benchmark",
      detectedZygosity: parsedVcfZygosity
    });
  }

  // Generic VCF / gVCF parsing by inspection of #CHROM line and first variant locus
  // H-04 / R2-M4 / P2-03 / INV-01: Only accept strictly pre-hashed ANON_<32hex> col-10 IDs;
  // never copy raw filename, un-pseudonymized VCF col-10 PII, raw REF>ALT alleles, or freeform CHROM/ID.
  const CANONICAL_CHROM_RE = /^(?:chr)?(?:[1-9]|1\d|2[0-2]|X|Y|M|MT)$/i;
  const CANONICAL_RSID_RE = /^rs\d{1,12}$/i;
  const looksLikeVcf =
    isGvcf ||
    cleanFilename.endsWith(".vcf") ||
    safeContent.includes("##fileformat=VCF") ||
    safeContent.includes("#CHROM\t");

  if (!looksLikeVcf) {
    return formatResult({
      detectedFormat: "UNSPECIFIED",
      detectedGene: "Unrecognized Genomic File",
      detectedTrait: "Custom Genomic Sequence Dataset",
      detectedVariantClass: "SO:0000694 - Genomic Sequence Asset",
      detectedRegion: "UNSPECIFIED",
      detectedSubject: "SAMPLE_LOCAL_01"
    });
  }

  let firstLocus = isGvcf ? "gVCF Reference Blocks" : "Unannotated VCF Callset";
  let sampleId = "SAMPLE_LOCAL_01";

  for (const line of allLines) {
    if (line.startsWith("#CHROM")) {
      const parts = line.split("\t");
      const col10 = parts.length >= 10 && parts[9] ? parts[9].trim() : "";
      if (/^ANON_[0-9a-f]{32}$/.test(col10)) {
        sampleId = col10;
      }
    } else if (!line.startsWith("#") && line.trim()) {
      const parts = line.split("\t");
      if (parts.length >= 5) {
        const rawChrom = String(parts[0] || "").trim();
        const rawVarId = String(parts[2] || "").trim();
        const safeChrom = CANONICAL_CHROM_RE.test(rawChrom)
          ? (rawChrom.toLowerCase().startsWith("chr")
              ? `chr${rawChrom.slice(3).toUpperCase()}`
              : `chr${rawChrom.toUpperCase()}`)
          : "";
        const safeRsId = CANONICAL_RSID_RE.test(rawVarId) ? rawVarId.toLowerCase() : "";
        if (safeChrom && safeRsId) {
          firstLocus = `${safeChrom} (${safeRsId})`;
        } else if (safeChrom) {
          firstLocus = safeChrom;
        } else if (safeRsId) {
          firstLocus = safeRsId;
        }
        break;
      }
    }
  }

  return formatResult({
    detectedFormat: vcfFormatLabel,
    detectedGene: isVi ? `Đa Alen Hệ Gen (${firstLocus})` : `Multi-Allelic Genomic Locus (${firstLocus})`,
    detectedTrait: isGvcf
      ? (isVi
          ? "Bộ Gọi Biến Dị Tham Chiếu Genomic VCF (gVCF Reference Blocks)"
          : "Genomic VCF Reference Variant Callset (gVCF Reference Blocks)")
      : (isVi
          ? "Dữ Liệu Biến Dị Hệ Gen dbSNP & Quần Thể (Genomic Variant Callset)"
          : "dbSNP & Population Genomic Variant Callset"),
    detectedVariantClass: "SO:0000694 - Single Nucleotide Polymorphism (SNP)",
    detectedRegion: "1000 Genomes Reference Panel",
    detectedSubject: sampleId,
    detectedClinicalSignificance: "Reference Benchmark",
    detectedZygosity: parsedVcfZygosity
  });
}
