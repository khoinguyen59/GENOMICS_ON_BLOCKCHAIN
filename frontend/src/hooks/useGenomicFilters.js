import { useState, useMemo, useCallback } from "react";

function asFilterSafeString(val) {
  if (typeof val === "string") return val;
  if (typeof val === "number" && Number.isFinite(val)) return String(val);
  if (typeof val === "boolean") return String(val);
  return "";
}

export function matchesBloodTypeFilter(dataset, filterBloodType) {
  const targetBlood = asFilterSafeString(filterBloodType).trim().toUpperCase();
  if (!targetBlood || targetBlood === "ALL") return true;
  const bg = asFilterSafeString(dataset?.bloodGroup).trim().toUpperCase();
  const bt = asFilterSafeString(dataset?.bloodType).trim().toUpperCase();
  return (bg.length > 0 && bg === targetBlood) || (bt.length > 0 && bt === targetBlood);
}

export function localizeZygosity(zyg, lang = "vi") {
  const str = asFilterSafeString(zyg).trim();
  const activeLang = lang === "en" ? "en" : "vi";
  if (!str || str.toUpperCase() === "UNSPECIFIED" || str.toUpperCase() === "N/A") {
    return activeLang === "en" ? "Unspecified" : "Chưa xác định";
  }
  const low = str.toLowerCase();
  const diploidMatch = str.match(/(?:^|[^0-9])(\d+)[/|](\d+)(?:$|[^0-9])/);
  if (low.includes("het") || (diploidMatch && diploidMatch[1] !== diploidMatch[2])) {
    return activeLang === "en" ? "0/1 (Heterozygous)" : "Dị hợp tử (0/1)";
  }
  if ((diploidMatch && diploidMatch[1] === "0" && diploidMatch[2] === "0") || (low.includes("hom") && low.includes("ref"))) {
    return activeLang === "en" ? "0/0 (Homozygous Ref)" : "Đồng hợp tử tham chiếu (0/0)";
  }
  if ((diploidMatch && diploidMatch[1] === diploidMatch[2]) || low.includes("hom")) {
    return activeLang === "en" ? "1/1 (Homozygous Alt)" : "Đồng hợp tử (1/1)";
  }
  return str;
}

export function useGenomicFilters({ datasets = [] } = {}) {
  const [filterKeyword, setFilterKeyword] = useState("");
  const [filterChromosome, setFilterChromosome] = useState("All");
  const [filterGene, setFilterGene] = useState("All");
  const [filterSignificance, setFilterSignificance] = useState("All");
  const [filterConsequence, setFilterConsequence] = useState("All");
  const [filterZygosity, setFilterZygosity] = useState("All");
  const [filterRegion, setFilterRegion] = useState("All");
  const [filterBloodType, setFilterBloodType] = useState("All");
  const [filterFormat, setFilterFormat] = useState("All");
  const [filterAssembly, setFilterAssembly] = useState("All");
  const [filterPlatform, setFilterPlatform] = useState("All");
  const [filterPriceTier, setFilterPriceTier] = useState("All");
  const [minPrice, setMinPrice] = useState("");
  const [maxPrice, setMaxPrice] = useState("");
  const [filterStatus, setFilterStatus] = useState("All");
  const [filterDuration, setFilterDuration] = useState("All");
  const [blindMatchIds, setBlindMatchIds] = useState(null);
  const [sortBy, setSortBy] = useState("newest");

  const resetFilters = useCallback(() => {
    setFilterKeyword(""); setFilterChromosome("All"); setFilterGene("All");
    setFilterSignificance("All"); setFilterConsequence("All"); setFilterZygosity("All");
    setFilterRegion("All"); setFilterBloodType("All"); setFilterFormat("All"); setFilterAssembly("All");
    setFilterPlatform("All"); setFilterPriceTier("All"); setMinPrice("");
    setMaxPrice(""); setFilterStatus("All"); setFilterDuration("All");
    setBlindMatchIds(null);
    setSortBy("newest");
  }, []);

  const filteredDatasets = useMemo(() => {
    const normChrom = (c) => {
      const s = asFilterSafeString(c).trim().toLowerCase().replace(/^chr/, "");
      return s === "mt" ? "m" : s;
    };
    const lowStr = (v) => asFilterSafeString(v).toLowerCase();
    const rawStr = (v) => asFilterSafeString(v);
    const list = Array.isArray(datasets) ? datasets : [];
    const filtered = list.filter((d) => {
      if (!d || typeof d !== "object") return false;
      const q = lowStr(filterKeyword).trim();
      const idStr = rawStr(d.dataId);
      const matchesKeyword = !q ||
        lowStr(d.disease).includes(q) || lowStr(d.gene).includes(q) ||
        lowStr(d.geneSymbol).includes(q) || lowStr(d.chromosome).includes(q) ||
        lowStr(d.rsId).includes(q) || lowStr(d.hpoTerm).includes(q) ||
        lowStr(d.clinvarId).includes(q) ||
        lowStr(d.region).includes(q) ||
        lowStr(d.ancestry).includes(q) ||
        lowStr(d.titleVi).includes(q) ||
        lowStr(d.titleEn).includes(q) ||
        lowStr(d.categoryVi).includes(q) ||
        lowStr(d.categoryEn).includes(q) ||
        lowStr(d.format).includes(q) ||
        lowStr(d.assembly).includes(q) ||
        lowStr(d.platform).includes(q) ||
        idStr === q ||
        idStr.includes(q) ||
        lowStr(d.bloodGroup).includes(q) ||
        lowStr(d.bloodType).includes(q);

      const chromStr = rawStr(d.chromosome);
      const matchesChrom = filterChromosome === "All" || (chromStr && normChrom(chromStr) === normChrom(filterChromosome));
      const fGeneLow = lowStr(filterGene);
      const matchesGene = filterGene === "All" || (lowStr(d.geneSymbol).includes(fGeneLow)) || (lowStr(d.gene).includes(fGeneLow));
      const matchesSig = filterSignificance === "All" || rawStr(d.clinicalSignificance) === filterSignificance;
      const matchesCons = filterConsequence === "All" || rawStr(d.consequence) === filterConsequence;
      const matchesZyg = filterZygosity === "All" || rawStr(d.zygosity).includes(rawStr(filterZygosity));
      const fRegLow = lowStr(filterRegion);
      const matchesRegion = filterRegion === "All" || lowStr(d.region).includes(fRegLow) || lowStr(d.ancestry).includes(fRegLow);
      const matchesBlood = matchesBloodTypeFilter(d, filterBloodType);
      const fFmtUp = rawStr(filterFormat).toUpperCase();
      const matchesFormat = filterFormat === "All" || rawStr(d.format).toUpperCase().includes(fFmtUp);
      const fAsmLow = lowStr(filterAssembly);
      const matchesAssembly = filterAssembly === "All" || lowStr(d.assembly).includes(fAsmLow);
      const fPlatLow = lowStr(filterPlatform);
      const matchesPlatform = filterPlatform === "All" || lowStr(d.platform).includes(fPlatLow);
      const matchesPriceTier = filterPriceTier === "All" ||
        (filterPriceTier === "Free" && d.price === 0) || (filterPriceTier === "Under100" && d.price <= 100) ||
        (filterPriceTier === "100To200" && d.price > 100 && d.price <= 200) || (filterPriceTier === "Over200" && d.price > 200);
      const matchesMinPrice = minPrice === "" || isNaN(Number(minPrice)) || Number(d.price) >= Number(minPrice);
      const matchesMaxPrice = maxPrice === "" || isNaN(Number(maxPrice)) || Number(d.price) <= Number(maxPrice);
      const matchesStatus = filterStatus === "All" || d.status === filterStatus;
      const matchesDuration = filterDuration === "All" || String(d.durationDays) === String(filterDuration);
      const matchesBlind = !Array.isArray(blindMatchIds) || blindMatchIds.includes(d.dataId);

      return (
        matchesKeyword && matchesChrom && matchesGene && matchesSig &&
        matchesCons && matchesZyg && matchesRegion && matchesBlood && matchesFormat &&
        matchesAssembly && matchesPlatform && matchesPriceTier &&
        matchesMinPrice && matchesMaxPrice && matchesStatus && matchesDuration && matchesBlind
      );
    });

    return [...filtered].sort((a, b) => {
      if (sortBy === "price-asc") return Number(a.price) - Number(b.price);
      if (sortBy === "price-desc") return Number(b.price) - Number(a.price);
      if (sortBy === "popular") return Number(b.accessCount || 0) - Number(a.accessCount || 0);
      if (sortBy === "id-asc") return a.dataId - b.dataId;
      return b.dataId - a.dataId;
    });
  }, [
    datasets, filterKeyword, filterChromosome, filterGene, filterSignificance,
    filterConsequence, filterZygosity, filterRegion, filterBloodType, filterFormat,
    filterAssembly, filterPlatform, filterPriceTier, minPrice, maxPrice,
    filterStatus, filterDuration, blindMatchIds, sortBy
  ]);

  const getActiveLang = (lang) => {
    if (lang === "en" || lang === "vi") return lang;
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage.getItem("geno_lang") || "vi";
    }
    return "vi";
  };

  const getLocalizedTitle = useCallback((item, lang) => {
    if (!item) return "";
    const activeLang = getActiveLang(lang);
    return activeLang === "en" ? (item.titleEn || item.disease) : (item.titleVi || item.disease);
  }, []);

  const getLocalizedTrait = useCallback((item, lang) => {
    if (!item) return "";
    const activeLang = getActiveLang(lang);
    return activeLang === "en" ? (item.traitEn || item.disease) : (item.traitVi || item.disease);
  }, []);

  const getLocalizedSignificance = useCallback((sig, lang) => {
    const activeLang = getActiveLang(lang);
    const clean = asFilterSafeString(sig).trim();
    if (!clean || clean.toUpperCase() === "UNSPECIFIED" || clean.toUpperCase() === "N/A") {
      return activeLang === "en" ? "Unspecified" : "Chưa xác định";
    }
    const mapVi = {
      "Physiological Traits": "Tính Trạng Thể Chất",
      "Physical Traits & Performance": "Tính Trạng Thể Chất & Hiệu Suất",
      "Sensory & Metabolism": "Chuyển Hóa & Vị Giác",
      "Reference Benchmark": "Chuẩn Đối Chứng",
      "Reference Genomes": "Hệ Gen Tham Chiếu",
      "1000 Genomes Project": "Dự Án 1000 Genomes",
      "On-Chain Cohort": "Mẫu Di Truyền On-Chain",
      "Carrier Screening": "Sàng Lọc Người Mang Gen", "Pharmacogenomics": "Dược Lý Di Truyền",
      "Population Genetics": "Di Truyền Quần Thể", "Morphological Traits": "Hình Thái Học",
      "NGS Sequencing Reads": "Giải Trình Tự NGS", "Functional Variation": "Biến Dị Chức Năng", "Pathogenic Risk": "Biến Dị Chức Năng"
    };
    const mapEn = {
      "Physiological Traits": "Physiological Traits",
      "Physical Traits & Performance": "Physical Traits & Performance",
      "Sensory & Metabolism": "Sensory & Metabolism",
      "Reference Benchmark": "Reference Benchmark",
      "Reference Genomes": "Reference Genomes",
      "1000 Genomes Project": "1000 Genomes Project",
      "On-Chain Cohort": "On-Chain Cohort",
      "Carrier Screening": "Carrier Screening", "Pharmacogenomics": "Pharmacogenomics",
      "Population Genetics": "Population Genetics", "Morphological Traits": "Morphological Traits",
      "NGS Sequencing Reads": "NGS Sequencing Reads", "Functional Variation": "Functional Variation", "Pathogenic Risk": "Functional Variation"
    };
    return activeLang === "en" ? (mapEn[clean] || clean) : (mapVi[clean] || clean);
  }, []);

  const getLocalizedConsequence = useCallback((cons, lang) => {
    const activeLang = getActiveLang(lang);
    const clean = asFilterSafeString(cons).trim();
    if (!clean || clean.toUpperCase() === "UNSPECIFIED" || clean.toUpperCase() === "N/A") {
      return activeLang === "en" ? "Unspecified" : "Chưa xác định";
    }
    const mapVi = {
      "missense_variant": "Biến dị sai nghĩa", "regulatory_variant": "Biến dị điều hòa",
      "stop_gained": "Đột biến kết thúc", "synonymous_variant": "Biến dị đồng nghĩa",
      "intron_variant": "Biến dị intron"
    };
    const mapEn = {
      "missense_variant": "Missense Variant", "regulatory_variant": "Regulatory Variant",
      "stop_gained": "Stop Gained", "synonymous_variant": "Synonymous Variant",
      "intron_variant": "Intron Variant"
    };
    return activeLang === "en" ? (mapEn[clean] || clean) : (mapVi[clean] || clean);
  }, []);

  const getLocalizedZygosity = useCallback((zyg, lang) => {
    return localizeZygosity(zyg, getActiveLang(lang));
  }, []);

  return {
    filterKeyword, setFilterKeyword, filterChromosome, setFilterChromosome,
    filterGene, setFilterGene, filterSignificance, setFilterSignificance,
    filterConsequence, setFilterConsequence, filterZygosity, setFilterZygosity,
    filterRegion, setFilterRegion, filterBloodType, setFilterBloodType, filterFormat, setFilterFormat,
    filterAssembly, setFilterAssembly, filterPlatform, setFilterPlatform,
    filterPriceTier, setFilterPriceTier, minPrice, setMinPrice,
    maxPrice, setMaxPrice, filterStatus, setFilterStatus,
    filterDuration, setFilterDuration, blindMatchIds, setBlindMatchIds, sortBy, setSortBy,
    resetFilters, filteredDatasets, getLocalizedTitle, getLocalizedTrait,
    getLocalizedSignificance, getLocalizedConsequence, getLocalizedZygosity
  };
}