/**
 * @file presetSyntheticSamples.js
 * @description Clean, non-pathological synthetic reference samples for all 13 PRESET_CATALOG entries (FE-01 & ADD-03b).
 *              Ensures Donor Minting Studio presets remain 100% functional without relying on raw seed files in dist/.
 */

export const KHV_1000G_MULTI_LOCUS_VCF =
  `##fileformat=VCFv4.2\n` +
  `##fileDate=20260919\n` +
  `##source=1000Genomes_Phase3_KHV_WGS\n` +
  `##reference=GRCh38\n` +
  `##INFO=<ID=AF,Number=A,Type=Float,Description="Global Allele Frequency">\n` +
  `##INFO=<ID=KHV_AF,Number=A,Type=Float,Description="Allele Frequency in 1000 Genomes Kinh in Ho Chi Minh City, Vietnam">\n` +
  `##INFO=<ID=EAS_AF,Number=A,Type=Float,Description="Allele Frequency in East Asian Cohort">\n` +
  `##INFO=<ID=GENE,Number=1,Type=String,Description="Gene Symbol">\n` +
  `##INFO=<ID=TRAIT,Number=1,Type=String,Description="Genomic Trait or Analysis Locus">\n` +
  `##INFO=<ID=CATEGORY,Number=1,Type=String,Description="Genomic Category">\n` +
  `##INFO=<ID=VT,Number=1,Type=String,Description="Variant Type">\n` +
  `##INFO=<ID=DP,Number=1,Type=Integer,Description="Total Depth Across Cohort">\n` +
  `##INFO=<ID=ANN,Number=.,Type=String,Description="Functional annotations">\n` +
  `##FORMAT=<ID=GT,Number=1,Type=String,Description="Genotype">\n` +
  `##FORMAT=<ID=DP,Number=1,Type=Integer,Description="Read Depth">\n` +
  `##FORMAT=<ID=GQ,Number=1,Type=Integer,Description="Genotype Quality">\n` +
  `#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tKHV01\tKHV02\tKHV03\tKHV04\n` +
  `chr12\t111803962\trs671\tG\tA\t100\tPASS\tAF=0.380;KHV_AF=0.520;EAS_AF=0.485;GENE=ALDH2;TRAIT=Alcohol_Dehydrogenase_Metabolism;CATEGORY=Population_Genomics;VT=SNP;DP=2400;ANN=A|missense_variant|MODERATE|ALDH2|transcript|NM_000690.4|protein_coding|12/13|c.1510G>A|p.Glu504Lys\tGT:DP:GQ\t0/1:42:99\t1/1:38:99\t0/1:45:99\t0/0:40:99\n` +
  `chr12\t111804200\trs671001\tC\tT\t100\tPASS\tAF=0.120;KHV_AF=0.150;EAS_AF=0.140;GENE=ALDH2;TRAIT=Exonic_Synonymous_Polymorphism;CATEGORY=Population_Genomics;VT=SNP;DP=2100;ANN=T|synonymous_variant|LOW|ALDH2|transcript|NM_000690.4|protein_coding|12/13|c.1548C>T|p.Leu516Leu\tGT:DP:GQ\t0/0:35:99\t0/1:41:99\t0/0:39:99\t0/0:42:99\n` +
  `chr12\t111815040\trs1229984\tC\tT\t100\tPASS\tAF=0.280;KHV_AF=0.340;EAS_AF=0.310;GENE=ADH1B;TRAIT=Alcohol_Metabolism_Enzyme_Rate;CATEGORY=Population_Genomics;VT=SNP;DP=2800;ANN=T|missense_variant|MODERATE|ADH1B|transcript|NM_000668.5|protein_coding|3/9|c.143C>T|p.Arg48His\tGT:DP:GQ\t0/1:48:99\t0/1:50:99\t1/1:52:99\t0/0:46:99`;

const buildSyntheticVcf = ({ chrom, pos, rsId, ref, alt, gene, trait, gt = "0/1", subject = "SYNTH_REF_01" }) =>
  `##fileformat=VCFv4.2\n##source=GenoChain_Synthetic_Preset_Reference\n##reference=GRCh38\n` +
  `#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\t${subject}\n` +
  `${chrom}\t${pos}\t${rsId}\t${ref}\t${alt}\t99\tPASS\tGENE=${gene};TRAIT=${trait}\tGT:DP:GQ\t${gt}:40:99`;

export const PRESET_SYNTHETIC_SAMPLES = {
  KHV_1000G: KHV_1000G_MULTI_LOCUS_VCF,
  NA12878_GIAB: buildSyntheticVcf({
    chrom: "chr20", pos: 2444518, rsId: "rs20001", ref: "G", alt: "A",
    gene: "ZNF343", trait: "NIST_GIAB_Benchmark_Truth_Callset", gt: "0/1", subject: "NIST_GIAB_NA12878"
  }),
  ACTN3_PERFORMANCE: buildSyntheticVcf({
    chrom: "chr11", pos: 66560624, rsId: "rs1815739", ref: "C", alt: "T",
    gene: "ACTN3", trait: "Fast_Twitch_Muscle_Fiber_R577X", gt: "0/1", subject: "SUBJECT_VN_ACTN3"
  }),
  HERC2_PIGMENTATION: buildSyntheticVcf({
    chrom: "chr15", pos: 28120472, rsId: "rs12913832", ref: "A", alt: "G",
    gene: "HERC2", trait: "Melanin_Pigmentation_Variation", gt: "0/1", subject: "SUBJECT_HERC2_01"
  }),
  TAS2R38_TASTE: buildSyntheticVcf({
    chrom: "chr7", pos: 141972804, rsId: "rs713598", ref: "G", alt: "C",
    gene: "TAS2R38", trait: "Bitter_Taste_PTC_Perception", gt: "0/1", subject: "SUBJECT_TAS2R38_VN"
  }),
  EDAR_MORPHOLOGY: buildSyntheticVcf({
    chrom: "chr2", pos: 108898064, rsId: "rs3827760", ref: "T", alt: "C",
    gene: "EDAR", trait: "Hair_Thickness_Morphology_Val370Ala", gt: "1/1", subject: "SUBJECT_EA_EDAR"
  }),
  LCT_LACTASE: buildSyntheticVcf({
    chrom: "chr2", pos: 135851076, rsId: "rs4988235", ref: "C", alt: "T",
    gene: "MCM6", trait: "Adult_Lactase_Persistence_Locus", gt: "1/1", subject: "DONOR_VN_KINH_02"
  }),
  ALDH2_METABOLISM: buildSyntheticVcf({
    chrom: "chr12", pos: 111803962, rsId: "rs671", ref: "G", alt: "A",
    gene: "ALDH2", trait: "Acetaldehyde_Metabolic_Clearance", gt: "0/1", subject: "DONOR_VN_KINH_01"
  }),
  ABCC11_EARWAX: buildSyntheticVcf({
    chrom: "chr16", pos: 48224287, rsId: "rs17822931", ref: "G", alt: "A",
    gene: "ABCC11", trait: "Dry_Earwax_Apocrine_Morphology", gt: "1/1", subject: "DONOR_VN_KINH_04"
  }),
  CYP1A2_CAFFEINE: buildSyntheticVcf({
    chrom: "chr15", pos: 74749576, rsId: "rs762551", ref: "A", alt: "C",
    gene: "CYP1A2", trait: "Hepatic_Caffeine_Clearance_Inducibility", gt: "0/1", subject: "DONOR_EA_03"
  }),
  WGS_FASTQ_READS:
    `@RUN_NOVASEQ_WGS:1:1101:1000:2000 length=73\n` +
    `ACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTA\n` +
    `+\n` +
    `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\n`,
  CHRM_MITOCHONDRIAL:
    `>NC_012920.1 Homo sapiens mitochondrion, synthetic rCRS reference segment\n` +
    `GATCACAGGTCTATCACCCTATTAACCACTCACGGGAGCTCTCCATGCATTTGGTATTTTCGTCTGGGGGGTATGCACGCGATAGCATTGCGAGACGCTGGAGCCGGAGCACCCTATGTCGCAGTATCTGTCTTTGATTCCTGCCTCATCCTATTATTTATCGCACCTACGTTCAATATTACAGGCGAACATACTTACTAAAGTGTGTTAATTAATTAATGCTTGTAGGACATAATAATAACAATTGAAT`,
  SAMTOOLS_REF_PANEL: buildSyntheticVcf({
    chrom: "chr20", pos: 14370, rsId: "rs6054257", ref: "G", alt: "A",
    gene: "SAMTOOLS_REF", trait: "Multi_Sample_Autosome_Reference_Panel", gt: "0/1", subject: "NA00001_1000G_TRIO"
  })
};
