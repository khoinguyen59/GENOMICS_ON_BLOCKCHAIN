import { useState, useCallback, useRef, useEffect } from "react";
import {
  decryptDatasetPayload,
  decryptSummaryReport,
  fetchPhenopacketMetadata
} from "../services/datasetService.js";
import {
  asSafeString,
  extractSafePhenopacketFields,
  resolveCatalogDisplayFields
} from "../utils/phenopacketSafeParser.js";

export function useDatasetDecryption({
  datasets = [],
  setPurchasedData,
  showToast = () => {},
  account: hookAccount,
  signer: hookSigner = null,
  contracts: hookContracts,
  researcherKeyPair: hookKeyPair,
  lang = "en"
} = {}) {
  const [decryptingDataId, setDecryptingDataId] = useState(null);
  const [decryptionProgress, setDecryptionProgress] = useState(0);
  const activeAccountRef = useRef(hookAccount);
  activeAccountRef.current = hookAccount;
  const decryptSeqRef = useRef(0);
  const decryptedBuffersRef = useRef(new Map());

  // Zero-fill all tracked decrypted plaintext/PDF RAM buffers on unmount
  useEffect(() => {
    const bufMap = decryptedBuffersRef.current;
    return () => {
      for (const entry of bufMap.values()) {
        if (entry.raw instanceof Uint8Array) entry.raw.fill(0);
        if (entry.pdf instanceof Uint8Array) entry.pdf.fill(0);
      }
      bufMap.clear();
    };
  }, []);

  const handleDecryptData = useCallback(
    async (dataId, options = {}) => {
      const activeAccount = options.account || hookAccount;
      const activeContracts = options.contracts || hookContracts;
      const activeSigner = options.signer || hookSigner || activeContracts?.signer || null;
      const activeKeyPair = options.researcherKeyPair || hookKeyPair;
      const mySeq = ++decryptSeqRef.current;
      const isStale = () => {
        if (decryptSeqRef.current !== mySeq) return true;
        const currentAcct = activeAccountRef.current;
        if (activeAccount && currentAcct && activeAccount.toLowerCase() !== currentAcct.toLowerCase()) {
          return true;
        }
        if (activeAccount && !currentAcct) return true;
        return false;
      };

      let decryptedPlaintext = null;
      let decryptedPdfBytes = null;
      let committed = false;

      try {
        const ds = (datasets || []).find((d) => d.dataId === dataId);
        if (!ds) return;

        setDecryptingDataId(dataId);
        setDecryptionProgress(10);
        showToast(
          lang === "vi"
            ? "1/4: Đang tải chuỗi gen mã hóa & báo cáo tóm tắt từ IPFS..."
            : "1/4: Fetching encrypted sequence & summary report from IPFS...",
          "info"
        );

        decryptedPlaintext = await decryptDatasetPayload({
          dataset: ds,
          account: activeAccount,
          contracts: activeContracts,
          signer: activeSigner,
          researcherKeyPair: activeKeyPair,
          onProgress: (p) => {
            if (!isStale()) setDecryptionProgress(p);
          }
        });

        if (isStale()) {
          return;
        }

        const partialWarnings = [];
        if (ds.summaryCid) {
          showToast(
            lang === "vi"
              ? "2/4: Đang giải mã báo cáo PDF-1.4 hệ gen..."
              : "2/4: Decrypting ISO 32000 / PDF-1.4 Genomic Summary...",
            "info"
          );
          try {
            decryptedPdfBytes = await decryptSummaryReport({
              dataset: ds,
              account: activeAccount,
              contracts: activeContracts,
              signer: activeSigner,
              researcherKeyPair: activeKeyPair
            });
          } catch (e) {
            if (isStale()) {
              if (decryptedPlaintext instanceof Uint8Array) decryptedPlaintext.fill(0);
              return;
            }
            if (/tamper|integrity|anchor|mismatch/i.test(e?.message || "")) {
              if (decryptedPlaintext instanceof Uint8Array) decryptedPlaintext.fill(0);
              if (decryptedPdfBytes instanceof Uint8Array) decryptedPdfBytes.fill(0);
              throw e;
            }
            console.warn("PDF summary report decryption warning:", e);
            const pdfWarnMsg =
              lang === "vi" ? `Lỗi báo cáo PDF: ${e.message}` : `PDF summary report error: ${e.message}`;
            partialWarnings.push(pdfWarnMsg);
            showToast(pdfWarnMsg, "warning");
          }
        }

        if (isStale()) {
          if (decryptedPlaintext instanceof Uint8Array) decryptedPlaintext.fill(0);
          if (decryptedPdfBytes instanceof Uint8Array) decryptedPdfBytes.fill(0);
          return;
        }

        let phenopacketJson = null;
        if (ds.metadataCid) {
          showToast(
            lang === "vi"
              ? "3/4: Đang tải và đối soát siêu dữ liệu GA4GH Phenopacket v2..."
              : "3/4: Fetching GA4GH Phenopacket v2 JSON metadata...",
            "info"
          );
          try {
            phenopacketJson = await fetchPhenopacketMetadata({
              metadataCid: ds.metadataCid,
              expectedMetadataHash: ds.metadataHash,
              signer: activeSigner,
              account: activeAccount,
              contracts: activeContracts,
              dataId: ds.dataId,
              dataset: ds,
              researcherKeyPair: activeKeyPair
            });
          } catch (e) {
            if (isStale()) {
              if (decryptedPlaintext instanceof Uint8Array) decryptedPlaintext.fill(0);
              if (decryptedPdfBytes instanceof Uint8Array) decryptedPdfBytes.fill(0);
              return;
            }
            if (/tamper|integrity|anchor|mismatch/i.test(e?.message || "")) {
              if (decryptedPlaintext instanceof Uint8Array) decryptedPlaintext.fill(0);
              if (decryptedPdfBytes instanceof Uint8Array) decryptedPdfBytes.fill(0);
              throw e;
            }
            console.warn("Phenopacket metadata fetch warning:", e);
            const metaWarnMsg =
              lang === "vi" ? `Lỗi siêu dữ liệu Phenopacket: ${e.message}` : `Phenopacket metadata error: ${e.message}`;
            partialWarnings.push(metaWarnMsg);
            showToast(metaWarnMsg, "warning");
          }
        }

        if (isStale()) {
          if (decryptedPlaintext instanceof Uint8Array) decryptedPlaintext.fill(0);
          if (decryptedPdfBytes instanceof Uint8Array) decryptedPdfBytes.fill(0);
          return;
        }

        const partialWarning = partialWarnings.length > 0 ? partialWarnings.join(" | ") : null;

        // PRIV-01 / F-01: When post-purchase decryption unwraps the full clinical Phenopacket (`GENOCHAIN_ENCRYPTED_PHENOPACKET_V2`),
        // project its unlocked clinical/genomic attributes onto the licensed dataset entry in volatile RAM!
        let unlockedTraits = {};
        if (
          phenopacketJson &&
          typeof phenopacketJson === "object" &&
          (Array.isArray(phenopacketJson.interpretations) ||
            Array.isArray(phenopacketJson.diseases) ||
            Array.isArray(phenopacketJson.files))
        ) {
          const extUnlocked = extractSafePhenopacketFields({
            ipfsMeta: phenopacketJson,
            raw: { rawCiphertextCid: ds.rawCid, summaryCiphertextCid: ds.summaryCid },
            dId: ds.dataId,
          });
          const dispUnlocked = resolveCatalogDisplayFields({
            ipfsMeta: phenopacketJson,
            extracted: extUnlocked,
            dId: ds.dataId,
          });
          unlockedTraits = {
            clinicalPhenopacketUnlocked: true,
            ...dispUnlocked,
            gene: extUnlocked.geneInfo,
            geneSymbol: extUnlocked.geneSym,
            chromosome: extUnlocked.chrom,
            pos: extUnlocked.posVal,
            rsId: extUnlocked.cleanRsId,
            clinicalSignificance: extUnlocked.sig,
            consequence: extUnlocked.cons,
            zygosity: extUnlocked.zyg,
            assembly: extUnlocked.refAssembly,
            format: extUnlocked.dataFormat || ds.format,
            platform: extUnlocked.seqPlatform || ds.platform,
            hpoTerm: asSafeString(extUnlocked.firstPhenoLabel) || ds.hpoTerm || "N/A",
            region: extUnlocked.hancestroLabel || extUnlocked.subjectAncestry || ds.region || "N/A",
            ancestry: extUnlocked.hancestroLabel || extUnlocked.subjectAncestry || ds.ancestry || "N/A",
            clinvarId:
              (extUnlocked.cleanRsId && extUnlocked.cleanRsId !== "N/A" ? `dbSNP:${extUnlocked.cleanRsId}` : "") ||
              ds.clinvarId ||
              "N/A",
            bloodGroup: extUnlocked.bloodGrp,
            bloodType: extUnlocked.bloodGrp,
          };
        }

        if (setPurchasedData) {
          const prevEntry = decryptedBuffersRef.current.get(dataId);
          if (prevEntry) {
            if (prevEntry.raw instanceof Uint8Array && prevEntry.raw !== decryptedPlaintext) {
              prevEntry.raw.fill(0);
            }
            if (prevEntry.pdf instanceof Uint8Array && prevEntry.pdf !== decryptedPdfBytes) {
              prevEntry.pdf.fill(0);
            }
          }
          decryptedBuffersRef.current.set(dataId, {
            raw: decryptedPlaintext instanceof Uint8Array ? decryptedPlaintext : null,
            pdf: decryptedPdfBytes instanceof Uint8Array ? decryptedPdfBytes : null
          });
          setPurchasedData((prev) =>
            (prev || []).map((p) =>
              p.dataId === dataId
                ? {
                    ...p,
                    ...unlockedTraits,
                    decryptedContent: decryptedPlaintext,
                    decryptedPdfBytes: decryptedPdfBytes,
                    phenopacketJson: phenopacketJson,
                    partialWarning
                  }
                : p
            )
          );
          committed = true;
        }

        const verifiedParts = [lang === "vi" ? "Chuỗi gốc" : "Raw Sequence"];
        if (decryptedPdfBytes) verifiedParts.push("PDF");
        if (phenopacketJson) verifiedParts.push("Phenopacket");
        if (partialWarning) {
          showToast(
            lang === "vi"
              ? `Đã giải mã (${verifiedParts.join(", ")}) nhưng thiếu tệp phụ: ${partialWarning}`
              : `Decrypted (${verifiedParts.join(", ")}) with partial artifact warning: ${partialWarning}`,
            "warning"
          );
        } else {
          showToast(
            lang === "vi"
              ? `Đã giải mã & đối soát khớp SHA-256 (${verifiedParts.join(", ")}).`
              : `Decrypted & SHA-256 verified (${verifiedParts.join(", ")}).`
          );
        }
      } catch (err) {
        if (!isStale()) {
          showToast((lang === "vi" ? "Lỗi giải mã: " : "Decryption error: ") + err.message, "error");
        }
      } finally {
        if (!committed) {
          if (decryptedPlaintext instanceof Uint8Array) decryptedPlaintext.fill(0);
          if (decryptedPdfBytes instanceof Uint8Array) decryptedPdfBytes.fill(0);
        }
        if (decryptSeqRef.current === mySeq) {
          setDecryptingDataId(null);
          setDecryptionProgress(0);
        }
      }
    },
    [datasets, setPurchasedData, showToast, hookAccount, hookSigner, hookContracts, hookKeyPair, lang]
  );

  const handleDownloadFile = useCallback(
    (content, filename, explicitMime = null) => {
      const cleanName = (filename || "Genomic_Data.vcf")
        .replace(/[/\\?%*:|"<>]/g, "_")
        .replace(/\s+/g, "_");
      const isBin = content instanceof Uint8Array || content instanceof ArrayBuffer;
      const bytes = content instanceof Uint8Array ? content : isBin ? new Uint8Array(content) : null;
      const isGzip = Boolean(bytes && bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b);
      const mimeType =
        explicitMime ||
        (isGzip
          ? "application/gzip"
          : isBin
          ? "application/octet-stream"
          : "text/plain;charset=utf-8");
      const blob = new Blob([content], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = cleanName;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(lang === "vi" ? `Đã tải tệp ${cleanName}` : `Downloaded ${cleanName}`);
    },
    [showToast, lang]
  );

  const handleDownloadPdf = useCallback(
    (pdfBytes, filename) => {
      if (!pdfBytes) {
        showToast(
          lang === "vi"
            ? "Báo cáo PDF hệ gen chưa sẵn sàng hoặc đang giải mã."
            : "Genomic PDF report not available or still decrypting.",
          "error"
        );
        return;
      }
      const cleanName = (filename || "Genomic_Report.pdf")
        .replace(/[/\\?%*:|"<>]/g, "_")
        .replace(/\s+/g, "_");
      const blob = new Blob([pdfBytes], { type: "application/pdf" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = cleanName;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(
        lang === "vi"
          ? `Đã tải Báo Cáo Tóm Tắt Hệ Gen: ${cleanName}`
          : `Downloaded Genomic Summary Report: ${cleanName}`
      );
    },
    [showToast, lang]
  );

  const handleClearDecryptedData = useCallback(
    (dataId = null) => {
      if (dataId === null) {
        decryptSeqRef.current += 1;
        setDecryptingDataId(null);
        setDecryptionProgress(0);
        for (const entry of decryptedBuffersRef.current.values()) {
          if (entry.raw instanceof Uint8Array) entry.raw.fill(0);
          if (entry.pdf instanceof Uint8Array) entry.pdf.fill(0);
        }
        decryptedBuffersRef.current.clear();
      } else {
        const entry = decryptedBuffersRef.current.get(dataId);
        if (entry) {
          if (entry.raw instanceof Uint8Array) entry.raw.fill(0);
          if (entry.pdf instanceof Uint8Array) entry.pdf.fill(0);
          decryptedBuffersRef.current.delete(dataId);
        }
      }
      if (!setPurchasedData) return;
      // Pure React state updater: zero in-place buffer mutation side effects inside setState
      setPurchasedData((prev) =>
        (prev || []).map((p) => {
          if (dataId === null || p.dataId === dataId) {
            return {
              ...p,
              decryptedContent: null,
              decryptedPdfBytes: null,
              phenopacketJson: null,
              partialWarning: null
            };
          }
          return p;
        })
      );
    },
    [setPurchasedData]
  );

  return {
    decryptingDataId,
    decryptionProgress,
    handleDecryptData,
    handleDownloadFile,
    handleDownloadPdf,
    handleClearDecryptedData
  };
}