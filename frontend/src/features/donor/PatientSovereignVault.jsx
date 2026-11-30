import React, { useState, useRef, useEffect, useCallback } from "react";
import { ethers } from "ethers";
import { useWeb3 } from "../../context/Web3Context";
import { useLanguage } from "../../context/LanguageContext";
import { useDatasets } from "../../context/DatasetContext";
import contractAddresses from "../../contracts/contractAddresses.json";
import GenomicZkVerifierABI from "../../contracts/GenomicZkVerifierABI.json";
import {
  DataOwnerShieldIcon,
  GenoTokenIcon,
  EditPencilIcon,
  CheckCircleIcon,
  CloseCrossIcon,
  SendPaperIcon,
  UserPlusIcon,
  DatabaseNodesIcon,
  WalletKeyIcon,
  SealedCipherIcon,
  CpuChipIcon,
  RefreshSpinIcon
} from "../../components/icons/GenoIcons";
import {
  exportSovereignVault,
  importSovereignVault,
  validateVaultPassphrase,
  hasConfirmedVaultBackupAsync,
  markVaultBackupConfirmed,
  computeBlindTagHex,
  computeDonorWitnessCommitment,
  claimZkTraitBounty,
  releaseEscrow as releaseEscrowSvc,
  setDatasetDispatcherOptOut,
  queryFilterChunked,
  getDeploymentStartBlock,
  buildResearcherCohortSearchEnvelope,
  getAllCohortBlindSaltsPersistent,
  persistCohortBlindSaltAsync,
  rotateRevokedDatasetEncryption,
  generatePrivateCohortSaltHex,
  PUBLIC_BLIND_TRAIT_KEYS
} from "../../services/datasetService";
import { useModalFocusTrap } from "../../hooks/useModalFocusTrap";
import { runWithConcurrency } from "../../utils/asyncResilience";
import {
  computeWalletDatasetRoyalty,
  selectVaultDatasetsForAccount
} from "../../utils/royaltyAccounting";
import {
  loadBlindTagsFromMemory,
  saveBlindTagsToMemory
} from "../../utils/blindTagMemoryStore";

const DEFAULT_PUBLIC_COHORT_SALT = "GENOCHAIN_COHORT_SALT_V1";

function generatePrivateBlindSalt() {
  const bytes = new Uint8Array(32);
  try {
    if (typeof window !== "undefined" && window.crypto?.getRandomValues) {
      window.crypto.getRandomValues(bytes);
    } else if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(bytes);
    }
    return generatePrivateCohortSaltHex ? "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("") : "";
  } finally {
    bytes.fill(0);
  }
}

function isNonPlaceholderBlindValue(val) {
  const s = String(val || "").trim();
  if (!s || s === "UNSPECIFIED" || s === "N/A") return false;
  if (/^(?:Target Locus:|Molecular Genomic Cohort #|Mẫu Hệ Gen Phân Tử #)/i.test(s)) return false;
  return true;
}

function loadBlindTagsFromSession(addr) {
  return loadBlindTagsFromMemory(addr);
}

function saveBlindTagsToSession(addr, mapObj) {
  saveBlindTagsToMemory(addr, mapObj);
}

export default function PatientSovereignVault({
  onUpdateStatus,
  onUpdatePrice,
  onGrantDirectAccess,
  onDispatchCapsule,
  onStoreOwnerHandoff,
  onAuthorizeWorker,
  onUpdateBlindTags,
  onReleaseEscrow
}) {
  const { account, signer, contracts, getProviderAndSigner, showToast, refreshBalance, refreshKeyVaultState } = useWeb3();
  const { datasets, getLocalizedTitle, fetchOnChainDatasets } = useDatasets();
  const { t, language } = useLanguage();
  const activeAccountRef = useRef(account);
  activeAccountRef.current = account;

  const [savedTagsByDataId, setSavedTagsByDataId] = useState(() => loadBlindTagsFromSession(account));
  const [shareResearcherAddr, setShareResearcherAddr] = useState("");
  const [sharedSearchEnvelope, setSharedSearchEnvelope] = useState("");
  const [postMintIpfsNotice, setPostMintIpfsNotice] = useState(() => {
    try {
      const raw = typeof window !== "undefined" ? window.sessionStorage?.getItem("GENO_POST_MINT_IPFS_STATUS") : null;
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.account && account && parsed.account.toLowerCase() === account.toLowerCase()) {
        return parsed;
      }
    } catch {}
    return null;
  });
  useEffect(() => {
    const initialMem = loadBlindTagsFromSession(account);
    setSavedTagsByDataId(initialMem);
    setShareResearcherAddr("");
    setSharedSearchEnvelope("");
    try {
      const rawNotice = typeof window !== "undefined" ? window.sessionStorage?.getItem("GENO_POST_MINT_IPFS_STATUS") : null;
      const parsedNotice = rawNotice ? JSON.parse(rawNotice) : null;
      if (parsedNotice && parsedNotice.account && account && parsedNotice.account.toLowerCase() === account.toLowerCase()) {
        setPostMintIpfsNotice(parsedNotice);
      } else {
        setPostMintIpfsNotice(null);
      }
    } catch {
      setPostMintIpfsNotice(null);
    }
    setTagsModalData(null);
    setGrantModalData(null);
    setDispatchModalData(null);
    setHandoffModalData(null);
    setRotateModalData(null);
    setRotateSeqTextInput("");
    setWorkerModalData(null);
    setEscrowModalData(null);
    // L-06: Immediately clear sensitive donor secrets/inputs on wallet switch or disconnect
    setZkWitnessSecret("");
    setExternalZkProofJson("");
    setUseExternalZkProof(false);
    setZkLabSignature("");
    setZkAttestationDeadline("");
    setZkDatasetRawHash("");
    setVaultPassphrase("");
    setTagSaltInput(DEFAULT_PUBLIC_COHORT_SALT);
    setShowPassphraseInput(false);
    setVaultFeedback(null);
    setPendingConfirmFingerprint("");
    setVaultBackupConfirmed(false);

    if (account) {
      const targetAcct = account;
      void getAllCohortBlindSaltsPersistent(targetAcct)
        .then((persistedRows) => {
          if (
            !Array.isArray(persistedRows) ||
            persistedRows.length === 0 ||
            !activeAccountRef.current ||
            activeAccountRef.current.toLowerCase() !== targetAcct.toLowerCase()
          ) {
            return;
          }
          const mergedMap = { ...loadBlindTagsFromSession(targetAcct) };
          for (const row of persistedRows) {
            if (row && row.scopeId && typeof row.salt === "string" && row.salt.trim()) {
              mergedMap[row.scopeId] = {
                entries: Array.isArray(row.entries) ? row.entries : [],
                salt: row.salt.trim(),
                customSaltUsed: row.salt.trim() !== DEFAULT_PUBLIC_COHORT_SALT,
              };
            }
          }
          saveBlindTagsToSession(targetAcct, mergedMap);
          setSavedTagsByDataId(mergedMap);
        })
        .catch(() => {});
    }
  }, [account]);
  const [dispatcherDisabledMap, setDispatcherDisabledMap] = useState({});
  const [busyDispatcherId, setBusyDispatcherId] = useState(null);
  const dispatcherSeqRef = useRef(0);
  const escrowModalSeqRef = useRef(0);
  const zkBountySeqRef = useRef(0);

  const [editingPriceDataId, setEditingPriceDataId] = useState(null);
  const [newPriceInput, setNewPriceInput] = useState("");
  const [grantModalData, setGrantModalData] = useState(null);
  const [grantRecipient, setGrantRecipient] = useState("");
  const [dispatchModalData, setDispatchModalData] = useState(null);
  const [dispatchRecipient, setDispatchRecipient] = useState("");
  const [handoffModalData, setHandoffModalData] = useState(null);
  const [handoffNextOwnerInput, setHandoffNextOwnerInput] = useState("");
  const [busyHandoff, setBusyHandoff] = useState(false);
  const [rotateModalData, setRotateModalData] = useState(null);
  const [rotateSeqTextInput, setRotateSeqTextInput] = useState("");
  const [busyRotate, setBusyRotate] = useState(false);
  const [workerModalData, setWorkerModalData] = useState(null);
  const [workerAddressInput, setWorkerAddressInput] = useState("");
  const [tagsModalData, setTagsModalData] = useState(null);
  const [tagKeyInput, setTagKeyInput] = useState("gene");
  const [tagValInput, setTagValInput] = useState("ALDH2");
  const [tagSaltInput, setTagSaltInput] = useState("");
  const [tagEntries, setTagEntries] = useState([]);
  const [escrowModalData, setEscrowModalData] = useState(null);
  const [escrowModalNowSec, setEscrowModalNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [escrowBuyerInput, setEscrowBuyerInput] = useState("");
  const [detectedEscrows, setDetectedEscrows] = useState([]);
  const [loadingEscrows, setLoadingEscrows] = useState(false);
  const [busyEscrowRelease, setBusyEscrowRelease] = useState(false);

  useEffect(() => {
    if (!escrowModalData) return undefined;
    const timer = setInterval(() => {
      setEscrowModalNowSec((prev) => prev + 1);
    }, 1000);
    return () => clearInterval(timer);
  }, [escrowModalData]);

  // ZK Trait Bounty Claim State (Data Provider)
  const [zkBounties, setZkBounties] = useState([]);
  const [zkWitnessSecret, setZkWitnessSecret] = useState("");
  const [useExternalZkProof, setUseExternalZkProof] = useState(false);
  const [externalZkProofJson, setExternalZkProofJson] = useState("");
  const [zkLabSignature, setZkLabSignature] = useState("");
  const [zkAttestationDeadline, setZkAttestationDeadline] = useState("");
  const [zkDatasetRawHash, setZkDatasetRawHash] = useState("");
  const [claimingBountyId, setClaimingBountyId] = useState(null);

  const loadDonorZkBounties = useCallback(async () => {
    const mySeq = ++zkBountySeqRef.current;
    try {
      const { provider: readProv } = await getProviderAndSigner();
      if (!readProv || zkBountySeqRef.current !== mySeq) return;
      const onChainZk = contracts?.registry ? await contracts.registry.zkVerifier().catch(() => ethers.ZeroAddress) : ethers.ZeroAddress;
      const targetZk = onChainZk && onChainZk !== ethers.ZeroAddress ? onChainZk : contractAddresses.GenomicZkVerifier;
      if (!targetZk || targetZk === ethers.ZeroAddress || zkBountySeqRef.current !== mySeq) return;
      const zk = new ethers.Contract(targetZk, GenomicZkVerifierABI, readProv);
      const count = Number(await zk.bountyCount());
      const latestBlock = await readProv.getBlock("latest").catch(() => null);
      const nowSec = latestBlock?.timestamp ? Number(latestBlock.timestamp) : Math.floor(Date.now() / 1000);
      const bountyIds = Array.from({ length: count }, (_, idx) => idx + 1);
      const fetchedRows = await runWithConcurrency(
        bountyIds,
        async (i) => {
          try {
            const [b, requiredAttestor, claimed] = await Promise.all([
              zk.bounties(i),
              zk.bountyRequiredAttestor?.(i).catch(() => ethers.ZeroAddress),
              account ? zk.hasClaimedBounty(i, account).catch(() => false) : Promise.resolve(false)
            ]);
            const isAttested = Boolean(requiredAttestor && requiredAttestor !== ethers.ZeroAddress);
            return {
              bountyId: Number(b.bountyId),
              targetTraitId: b.targetTraitId,
              traitDescription: b.traitDescription,
              rewardPerClaim: Number(ethers.formatUnits(b.rewardPerClaim, 18)),
              maxClaims: Number(b.maxClaims),
              currentClaims: Number(b.currentClaims),
              remainingFunding: Number(ethers.formatUnits(b.remainingFunding, 18)),
              isActive: Boolean(b.isActive) && nowSec < Number(b.expiresAt) && Number(b.currentClaims) < Number(b.maxClaims),
              claimed: Boolean(claimed),
              requiredAttestor: isAttested ? requiredAttestor : null,
              isAttested
            };
          } catch {
            return null;
          }
        },
        6
      );
      if (zkBountySeqRef.current !== mySeq) return;
      setZkBounties(fetchedRows.filter(Boolean));
    } catch {}
  }, [account, contracts, getProviderAndSigner]);

  useEffect(() => {
    loadDonorZkBounties();
  }, [loadDonorZkBounties]);

  const handleClaimZkBounty = async (bounty) => {
    if (!account) {
      showToast(t("vaultErrConnectWallet"), "error");
      return;
    }
    const trimmedWitness = zkWitnessSecret.trim();
    const trimmedProofJson = externalZkProofJson.trim();
    if (useExternalZkProof && !trimmedProofJson) {
      showToast(t("zkExternalProofMissing"), "error");
      return;
    }
    if (!useExternalZkProof && !trimmedWitness) {
      showToast(t("zkWitnessRequired"), "error");
      return;
    }
    const trimmedLabSig = zkLabSignature.trim();
    const parsedDeadline = Number(zkAttestationDeadline.trim());
    if (bounty.isAttested) {
      if (!/^0x[0-9a-fA-F]{130}$/.test(trimmedLabSig) || !Number.isFinite(parsedDeadline) || parsedDeadline <= 0) {
        showToast(t("zkLabAttestationRequired"), "error");
        return;
      }
    }
    const claimAccount = account;
    try {
      setClaimingBountyId(bounty.bountyId);
      const provAndSigner = await getProviderAndSigner();
      const readProv = provAndSigner?.provider;
      if (bounty.isAttested && bounty.requiredAttestor && readProv) {
        const onChainZk = contracts?.registry ? await contracts.registry.zkVerifier().catch(() => ethers.ZeroAddress) : ethers.ZeroAddress;
        const targetZk = onChainZk && onChainZk !== ethers.ZeroAddress ? onChainZk : contractAddresses.GenomicZkVerifier;
        if (targetZk && targetZk !== ethers.ZeroAddress) {
          const zkRead = new ethers.Contract(targetZk, GenomicZkVerifierABI, readProv);
          const [strictLab, isApproved] = await Promise.all([
            zkRead.requireLabAttestation?.().catch(() => false),
            zkRead.approvedLabAttestors?.(bounty.requiredAttestor).catch(() => true)
          ]);
          if (strictLab && !isApproved) {
            showToast(t("zkLabAttestorRevokedErr"), "error");
            return;
          }
        }
      }
      if (bounty.isAttested) {
        if (!zkDatasetRawHash || !/^0x[0-9a-fA-F]{64}$/.test(zkDatasetRawHash) || zkDatasetRawHash === ethers.ZeroHash) {
          showToast(t("zkDatasetRequiredErr"), "error");
          return;
        }
      }
      const activeSigner = signer || provAndSigner?.signer;
      showToast(`${t("zkGeneratingProofToast")}${bounty.bountyId}...`, "info");
      await claimZkTraitBounty({
        bountyId: bounty.bountyId,
        targetTraitId: bounty.targetTraitId,
        witnessSecret: trimmedWitness,
        explicitProof: useExternalZkProof ? (trimmedProofJson || null) : null,
        rawDataHash: bounty.isAttested ? zkDatasetRawHash : (zkDatasetRawHash || null),
        attestationDeadline: bounty.isAttested ? Math.floor(parsedDeadline) : null,
        labSignature: bounty.isAttested ? trimmedLabSig : null,
        account: claimAccount,
        signer: activeSigner
      });
      showToast(`${t("zkClaimSuccessPrefix")} +${bounty.rewardPerClaim} $GENO (#${bounty.bountyId}).`);
      // Only refresh balances/catalog for the claiming account if the user has not switched wallets mid-tx
      if (activeAccountRef.current && activeAccountRef.current.toLowerCase() === claimAccount.toLowerCase()) {
        await refreshBalance?.(claimAccount);
        await fetchOnChainDatasets?.(claimAccount);
      } else if (activeAccountRef.current) {
        await refreshBalance?.(activeAccountRef.current);
      }
      await loadDonorZkBounties();
    } catch (err) {
      const msg = err.shortMessage || err.message || "";
      showToast(`${t("zkClaimFailedPrefix")}${msg}`, "error");
    } finally {
      setClaimingBountyId(null);
    }
  };

  const [vaultLoading, setVaultLoading] = useState(false);
  const [vaultFeedback, setVaultFeedback] = useState(null);
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [showPassphraseInput, setShowPassphraseInput] = useState(true);
  const [useWalletSigVaultKdf, setUseWalletSigVaultKdf] = useState(false);
  const [pendingConfirmFingerprint, setPendingConfirmFingerprint] = useState("");
  const pendingConfirmAccountRef = useRef("");
  const [vaultBackupConfirmed, setVaultBackupConfirmed] = useState(false);
  const fileInputRef = useRef(null);

  const grantModalRef = useModalFocusTrap(Boolean(grantModalData), () => setGrantModalData(null));
  const dispatchModalRef = useModalFocusTrap(Boolean(dispatchModalData), () => setDispatchModalData(null));
  const handoffModalRef = useModalFocusTrap(Boolean(handoffModalData), () => setHandoffModalData(null));
  const rotateModalRef = useModalFocusTrap(Boolean(rotateModalData), () => setRotateModalData(null));
  const workerModalRef = useModalFocusTrap(Boolean(workerModalData), () => setWorkerModalData(null));
  const tagsModalRef = useModalFocusTrap(Boolean(tagsModalData), () => setTagsModalData(null));
  const escrowModalRef = useModalFocusTrap(Boolean(escrowModalData), () => setEscrowModalData(null));

  const { ownedDatasets: myDatasets, vaultDatasets } = selectVaultDatasetsForAccount(datasets, account);

  const myDatasetIdsKey = myDatasets.map((d) => d.dataId).join(",");

  useEffect(() => {
    const mySeq = ++dispatcherSeqRef.current;
    if (!contracts?.registry || typeof contracts.registry.dispatcherDisabled !== "function" || !myDatasetIdsKey) {
      setDispatcherDisabledMap({});
      return;
    }
    const ids = myDatasetIdsKey.split(",").map((s) => Number(s)).filter((n) => Number.isFinite(n) && n > 0);
    (async () => {
      const entries = await runWithConcurrency(
        ids,
        async (id) => {
          try {
            const disabled = Boolean(await contracts.registry.dispatcherDisabled(id));
            return [id, disabled];
          } catch {
            return [id, false];
          }
        },
        6
      );
      if (dispatcherSeqRef.current !== mySeq) return;
      const nextMap = {};
      for (const [id, val] of entries) nextMap[id] = val;
      setDispatcherDisabledMap(nextMap);
    })();
  }, [contracts, myDatasetIdsKey]);

  const handleToggleDispatcherOptOut = async (dataId) => {
    try {
      setBusyDispatcherId(dataId);
      const activeSigner = signer || (await getProviderAndSigner?.())?.signer;
      if (!activeSigner) {
        showToast(t("vaultErrConnectWallet"), "error");
        return;
      }
      const nextDisabled = !Boolean(dispatcherDisabledMap[dataId]);
      await setDatasetDispatcherOptOut({
        dataId,
        disabled: nextDisabled,
        account,
        signer: activeSigner
      });
      setDispatcherDisabledMap((prev) => ({ ...prev, [dataId]: nextDisabled }));
      showToast(`${nextDisabled ? t("vaultDispatcherUpdatedOff") : t("vaultDispatcherUpdatedOn")}${dataId}`);
    } catch (err) {
      showToast((err.shortMessage || err.message), "error");
    } finally {
      setBusyDispatcherId(null);
    }
  };

  useEffect(() => {
    if (zkDatasetRawHash && !myDatasets.some((d) => d.rawDataHash === zkDatasetRawHash)) {
      setZkDatasetRawHash("");
      return;
    }
    if (!zkDatasetRawHash) {
      const firstValid = myDatasets.find((d) => d.rawDataHash && /^0x[0-9a-fA-F]{64}$/.test(d.rawDataHash));
      if (firstValid) {
        setZkDatasetRawHash(firstValid.rawDataHash);
      }
    }
  }, [zkDatasetRawHash, myDatasets]);

  const handleStartEditPrice = (d) => {
    setEditingPriceDataId(d.dataId);
    setNewPriceInput(d.priceFormatted || d.price.toString());
  };

  const handleSavePrice = async (dataId) => {
    const trimmed = String(newPriceInput ?? "").trim();
    if (!/^\d+(\.\d{1,18})?$/.test(trimmed) || ethers.parseUnits(trimmed, 18) <= 0n) {
      showToast(t("vaultErrPositivePrice"), "error");
      return;
    }
    const ok = await onUpdatePrice?.(dataId, trimmed);
    if (ok) {
      setEditingPriceDataId(null);
    }
  };

  const handleExecuteGrant = async () => {
    const cleanRecipient = String(grantRecipient || "").trim();
    if (!ethers.isAddress(cleanRecipient)) {
      showToast(t("vaultErrInvalidAddress"), "error");
      return;
    }
    const ok = await onGrantDirectAccess?.(grantModalData.dataId, cleanRecipient);
    if (ok) {
      setGrantModalData(null);
      setGrantRecipient("");
    }
  };

  const handleExecuteDispatch = async () => {
    const cleanRecipient = String(dispatchRecipient || "").trim();
    if (!ethers.isAddress(cleanRecipient)) {
      showToast(t("vaultErrInvalidAddress"), "error");
      return;
    }
    const ok = await onDispatchCapsule?.({
      dataId: dispatchModalData.dataId,
      recipientAddress: cleanRecipient,
      rawCid: dispatchModalData.rawCid
    });
    if (ok) {
      setDispatchModalData(null);
      setDispatchRecipient("");
    }
  };

  useEffect(() => {
    pendingConfirmAccountRef.current = "";
    setPendingConfirmFingerprint("");
  }, [account]);

  useEffect(() => {
    let cancelled = false;
    if (!account) {
      setVaultBackupConfirmed(false);
      return;
    }
    void hasConfirmedVaultBackupAsync(account)
      .then((ok) => {
        if (!cancelled) setVaultBackupConfirmed(Boolean(ok));
      })
      .catch(() => {
        if (!cancelled) setVaultBackupConfirmed(false);
      });
    return () => {
      cancelled = true;
    };
  }, [account, datasets]);

  const prepareVaultExportPayload = async (targetAccount = account) => {
    if (!targetAccount) {
      showToast(t("vaultErrConnectWallet"), "error");
      return null;
    }
    const cleanPass = vaultPassphrase.trim() || null;
    if (!useWalletSigVaultKdf && !cleanPass) {
      setShowPassphraseInput(true);
      const errMsg = t("vaultPassphraseRequiredErr");
      setVaultFeedback({ type: "error", msg: errMsg });
      showToast(errMsg, "error");
      return null;
    }
    if (!useWalletSigVaultKdf || cleanPass) {
      try {
        validateVaultPassphrase(cleanPass || "");
      } catch (pwErr) {
        const errMsg = pwErr?.message || t("vaultPassphraseTooShort");
        setVaultFeedback({ type: "error", msg: errMsg });
        showToast(errMsg, "error");
        return null;
      }
    }
    const effectivePass = useWalletSigVaultKdf && !cleanPass ? null : cleanPass;
    const activeSigner = effectivePass ? null : (signer || (await getProviderAndSigner?.())?.signer);
    const exportResult = await exportSovereignVault({
      signer: activeSigner,
      account: targetAccount,
      password: effectivePass,
      contracts,
      datasets,
      includeMeta: true,
      verifyDeterministicSignature: !effectivePass
    });
    const payloadJson = typeof exportResult === "string" ? exportResult : exportResult.payloadJson;
    const vaultFingerprint = typeof exportResult === "object" && exportResult ? (exportResult.vaultFingerprint || "") : "";
    const shortAddr = targetAccount.slice(0, 8);
    const filename = `genochain-sovereign-vault-${shortAddr}-${Date.now()}.json`;
    return { payloadJson, vaultFingerprint, filename };
  };

  const handleExportVaultPicker = async () => {
    const exportAccount = account;
    setVaultLoading(true);
    setVaultFeedback(null);
    try {
      const prepared = await prepareVaultExportPayload(exportAccount);
      if (!prepared) return;
      const { payloadJson, vaultFingerprint, filename } = prepared;
      if (typeof window === "undefined" || typeof window.showSaveFilePicker !== "function") {
        throw new Error(t("vaultExportError"));
      }
      const handle = await window.showSaveFilePicker({
        suggestedName: filename,
        types: [{ description: "GenoChain Sovereign Vault (.json)", accept: { "application/json": [".json"] } }]
      });
      const writable = await handle.createWritable();
      try {
        await writable.write(payloadJson);
        await writable.close();
      } catch (writeErr) {
        try {
          await writable.abort?.();
        } catch {
          // ignore stream abort cleanup errors
        }
        throw writeErr;
      }

      // CRY-02: Confirm ONLY after writable.close() succeeds, binding the exact exportedFingerprint to exportAccount
      if (vaultFingerprint && exportAccount) {
        markVaultBackupConfirmed(exportAccount, vaultFingerprint);
      }
      if ((activeAccountRef.current || "").toLowerCase() !== (exportAccount || "").toLowerCase()) return;
      pendingConfirmAccountRef.current = "";
      setPendingConfirmFingerprint("");
      const confirmedNow = await hasConfirmedVaultBackupAsync(exportAccount);
      if ((activeAccountRef.current || "").toLowerCase() !== (exportAccount || "").toLowerCase()) return;
      setVaultBackupConfirmed(confirmedNow);

      const parsed = JSON.parse(payloadJson);
      if (confirmedNow) {
        const successMsg = `${t("vaultExportSuccessPrefix")} (${parsed.capsuleCount || 0} ${t("vaultExportCapsulesSuffix")}).`;
        setVaultFeedback({ type: "success", msg: successMsg });
        showToast?.(successMsg, "success");
      } else {
        const warnMsg = t("vaultNewKeyAddedDuringSaveNotice");
        setVaultFeedback({ type: "error", msg: warnMsg });
        showToast?.(warnMsg, "warning");
      }
    } catch (err) {
      if ((activeAccountRef.current || "").toLowerCase() === (exportAccount || "").toLowerCase()) {
        if (err?.name === "AbortError") {
          const cancelMsg = t("vaultExportCancelledNotice");
          setVaultFeedback({ type: "error", msg: cancelMsg });
          showToast?.(cancelMsg, "info");
        } else {
          console.error("Vault picker export error:", err);
          if (/non-deterministic wallet signature/i.test(String(err?.message || ""))) {
            setShowPassphraseInput(true);
            setUseWalletSigVaultKdf(false);
            const detMsg = t("vaultWalletSigNonDeterministicErr");
            setVaultFeedback({ type: "error", msg: detMsg });
            showToast?.(detMsg, "error");
          } else {
            setVaultFeedback({ type: "error", msg: err.message || t("vaultExportError") });
          }
        }
      }
      try {
        const curAcct = activeAccountRef.current;
        const confirmed = curAcct ? await hasConfirmedVaultBackupAsync(curAcct) : false;
        if ((activeAccountRef.current || "").toLowerCase() === (curAcct || "").toLowerCase()) {
          setVaultBackupConfirmed(confirmed);
        }
      } catch {
        setVaultBackupConfirmed(false);
      }
    } finally {
      setVaultLoading(false);
    }
  };

  const handleExportVaultDownload = async () => {
    const exportAccount = account;
    setVaultLoading(true);
    setVaultFeedback(null);
    try {
      const prepared = await prepareVaultExportPayload(exportAccount);
      if (!prepared) return;
      const { payloadJson, vaultFingerprint, filename } = prepared;

      const blob = new Blob([payloadJson], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(() => URL.revokeObjectURL(url), 1000);

      // CRY-02: Do NOT auto-confirm on <a download>; guard against mid-export wallet switches before binding pending fingerprint
      if ((activeAccountRef.current || "").toLowerCase() !== (exportAccount || "").toLowerCase()) return;
      pendingConfirmAccountRef.current = (exportAccount || "").toLowerCase();
      setPendingConfirmFingerprint(vaultFingerprint || "");
      const confirmedNow = await hasConfirmedVaultBackupAsync(exportAccount);
      if ((activeAccountRef.current || "").toLowerCase() !== (exportAccount || "").toLowerCase()) return;
      setVaultBackupConfirmed(confirmedNow);

      const parsed = JSON.parse(payloadJson);
      const promptMsg = `${t("vaultExportSuccessPrefix")} (${parsed.capsuleCount || 0} ${t("vaultExportCapsulesSuffix")}). ${t("vaultConfirmSavedPrompt")}`;
      setVaultFeedback({ type: "success", msg: promptMsg });
      showToast?.(promptMsg, "info");
    } catch (err) {
      if ((activeAccountRef.current || "").toLowerCase() === (exportAccount || "").toLowerCase()) {
        console.error("Vault export error:", err);
        if (/non-deterministic wallet signature/i.test(String(err?.message || ""))) {
          setShowPassphraseInput(true);
          setUseWalletSigVaultKdf(false);
          const detMsg = t("vaultWalletSigNonDeterministicErr");
          setVaultFeedback({ type: "error", msg: detMsg });
          showToast?.(detMsg, "error");
        } else {
          setVaultFeedback({ type: "error", msg: err.message || t("vaultExportError") });
        }
      }
    } finally {
      setVaultLoading(false);
    }
  };

  const handleConfirmVaultBackupSaved = async () => {
    const confirmAccount = account;
    if (!confirmAccount || !pendingConfirmFingerprint) return;
    if (
      pendingConfirmAccountRef.current &&
      pendingConfirmAccountRef.current !== confirmAccount.toLowerCase()
    ) {
      pendingConfirmAccountRef.current = "";
      setPendingConfirmFingerprint("");
      return;
    }
    markVaultBackupConfirmed(confirmAccount, pendingConfirmFingerprint);
    pendingConfirmAccountRef.current = "";
    setPendingConfirmFingerprint("");
    const confirmedNow = await hasConfirmedVaultBackupAsync(confirmAccount);
    if ((activeAccountRef.current || "").toLowerCase() !== (confirmAccount || "").toLowerCase()) return;
    setVaultBackupConfirmed(confirmedNow);
    if (confirmedNow) {
      const okMsg = t("vaultBackupConfirmedToast");
      setVaultFeedback({ type: "success", msg: okMsg });
      showToast?.(okMsg, "success");
    } else {
      const warnMsg = t("vaultNewKeyAddedDuringSaveNotice");
      setVaultFeedback({ type: "error", msg: warnMsg });
      showToast?.(warnMsg, "warning");
    }
  };

  const handleImportVaultFile = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setVaultLoading(true);
    setVaultFeedback(null);
    try {
      const text = await file.text();
      const activeSigner = signer || (await getProviderAndSigner?.())?.signer;
      const res = await importSovereignVault({
        signer: activeSigner,
        account,
        backupData: text,
        password: vaultPassphrase.trim() || null
      });

      await refreshKeyVaultState?.();

      const successMsg = `${t("vaultImportSuccessPrefix")} (${res.restoredCount} ${t("vaultImportRestoredSuffix")})`;
      if (res?.keyRotated) {
        const rotatedWarn = t("vaultImportRotatedWarning");
        setVaultFeedback({ type: "success", msg: `${successMsg} ${rotatedWarn}` });
        showToast?.(rotatedWarn, "warning");
      } else {
        setVaultFeedback({ type: "success", msg: successMsg });
        showToast?.(successMsg, "success");
      }
    } catch (err) {
      console.error("Vault import error:", err);
      setVaultFeedback({ type: "error", msg: err.message || t("vaultImportError") });
    } finally {
      setVaultLoading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  return (
    <div>
      {/* Sovereign Decryption Key Vault & Cold Backup Bar */}
      <div
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "var(--radius-md)",
          padding: "16px 20px",
          marginBottom: "18px",
          display: "flex",
          flexDirection: "column",
          gap: "12px"
        }}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <DatabaseNodesIcon size={20} color="#10b981" />
            <div>
              <div style={{ fontSize: "13px", fontWeight: 700, color: "var(--text-primary)", display: "flex", alignItems: "center", gap: "8px" }}>
                <span>{t("vaultIndexedDbTitle")}</span>
                <span
                  className="status-badge-chip badge-active"
                  style={{
                    fontSize: "10px",
                    padding: "2px 8px",
                    borderRadius: "12px",
                    fontFamily: "var(--font-mono)",
                    fontWeight: 600
                  }}
                >
                  {String(t("vaultActivePersistence")).replace(/^[●•]\s*/, "")}
                </span>
              </div>
              <div style={{ fontSize: "11px", color: "var(--text-secondary)", marginTop: "2px" }}>
                {t("vaultIndexedDbSub")}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <input
              type="file"
              ref={fileInputRef}
              accept=".json"
              aria-label={t("ariaImportVaultJson")}
              id="vault-file-import"
              style={{ display: "none" }}
              onChange={handleImportVaultFile}
            />
            <button
              className="btn-terminal btn-terminal-ghost"
              onClick={() => setShowPassphraseInput((prev) => !prev)}
              style={{ fontSize: "11px", height: "30px", padding: "0 10px" }}
              type="button"
            >
              <WalletKeyIcon size={12} color="#94a3b8" />
              <span>{showPassphraseInput ? t("vaultHidePassphrase") : t("vaultSetPassphrase")}</span>
            </button>
            {typeof window !== "undefined" && typeof window.showSaveFilePicker === "function" && (
              <button
                id="btn-export-vault-picker"
                className="btn-terminal btn-terminal-primary"
                onClick={handleExportVaultPicker}
                disabled={vaultLoading || !account}
                style={{ fontSize: "11px", height: "30px", padding: "0 12px" }}
                type="button"
              >
                <SealedCipherIcon size={12} />
                <span>{vaultLoading ? t("vaultSecuring") : t("vaultExportPickerBtn")}</span>
              </button>
            )}
            <button
              id="btn-export-vault-download"
              className="btn-terminal btn-terminal-primary"
              onClick={handleExportVaultDownload}
              disabled={vaultLoading || !account}
              style={{ fontSize: "11px", height: "30px", padding: "0 12px" }}
              type="button"
            >
              <SealedCipherIcon size={12} />
              <span>{vaultLoading ? t("vaultSecuring") : t("vaultExportJson")}</span>
            </button>
            {pendingConfirmFingerprint && (
              <button
                id="btn-confirm-vault-saved"
                className="btn-terminal btn-terminal-success"
                onClick={handleConfirmVaultBackupSaved}
                style={{ fontSize: "11px", height: "30px", padding: "0 12px" }}
                type="button"
              >
                <CheckCircleIcon size={12} color="#10b981" />
                <span>{t("btnConfirmVaultSaved")}</span>
              </button>
            )}
            <button
              className="btn-terminal btn-terminal-success"
              onClick={() => fileInputRef.current?.click()}
              disabled={vaultLoading || !account}
              style={{ fontSize: "11px", height: "30px", padding: "0 12px" }}
              type="button"
            >
              <CheckCircleIcon size={12} color="#10b981" />
              <span>{vaultLoading ? t("vaultRestoring") : t("vaultImportJson")}</span>
            </button>
          </div>
        </div>
        {!vaultBackupConfirmed && account && (
          <div
            id="vault-backup-unconfirmed-notice"
            style={{
              fontSize: "11px",
              color: "var(--accent-amber-text)",
              background: "rgba(245, 158, 11, 0.08)",
              border: "1px solid rgba(245, 158, 11, 0.3)",
              borderRadius: "var(--radius-sm)",
              padding: "6px 10px"
            }}
          >
            {t("vaultBackupUnconfirmedBanner")}
          </div>
        )}

        {showPassphraseInput && (
          <div style={{ display: "flex", flexDirection: "column", gap: "8px", background: "var(--bg-input)", padding: "8px 12px", borderRadius: "var(--radius-sm)", border: "1px solid var(--border-subtle)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <label
                htmlFor="vault-passphrase-input"
                style={{ fontSize: "11px", fontFamily: "var(--font-mono)", color: "var(--text-muted)" }}
              >
                {t("vaultPassphrasePrompt")}
              </label>
              <input
                id="vault-passphrase-input"
                type="password"
                placeholder={t("vaultPassphrasePlaceholder")}
                value={vaultPassphrase}
                onChange={(e) => setVaultPassphrase(e.target.value)}
                style={{
                  flex: "1 1 240px",
                  padding: "4px 8px",
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-strong)",
                  color: "var(--text-primary)",
                  fontSize: "11px",
                  fontFamily: "var(--font-mono)",
                  borderRadius: "4px"
                }}
              />
            </div>
            <label
              htmlFor="vault-wallet-sig-optin"
              style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "11px", color: "var(--text-secondary)", cursor: "pointer", minHeight: "24px" }}
            >
              <input
                id="vault-wallet-sig-optin"
                type="checkbox"
                checked={useWalletSigVaultKdf}
                onChange={(e) => setUseWalletSigVaultKdf(e.target.checked)}
              />
              <span>{t("vaultWalletSigOptInLabel")}</span>
            </label>
            {useWalletSigVaultKdf && (
              <div
                role="note"
                style={{
                  padding: "6px 10px",
                  borderRadius: "4px",
                  border: "1px solid rgba(245, 158, 11, 0.35)",
                  background: "rgba(245, 158, 11, 0.08)",
                  color: "var(--text-secondary)",
                  fontSize: "11px",
                  lineHeight: 1.45
                }}
              >
                {t("vaultWalletSigPhishingWarn")}
              </div>
            )}
          </div>
        )}
        <div
          role="note"
          style={{
            fontSize: "11px",
            lineHeight: 1.45,
            color: "var(--text-muted)",
            padding: "6px 10px",
            borderRadius: "var(--radius-sm)",
            border: "1px solid var(--border-subtle)",
            background: "var(--bg-input)"
          }}
        >
          {t("revokePhysicalLimitDisclosure")}
        </div>

        {vaultFeedback && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: "var(--radius-sm)",
              fontSize: "11.5px",
              fontFamily: "var(--font-mono)",
              background: vaultFeedback.type === "success" ? "rgba(16, 185, 129, 0.12)" : "rgba(239, 68, 68, 0.12)",
              color: vaultFeedback.type === "success" ? "var(--accent-emerald-text)" : "var(--accent-rose-text)",
              border: `1px solid ${vaultFeedback.type === "success" ? "rgba(16, 185, 129, 0.3)" : "rgba(239, 68, 68, 0.3)"}`
            }}
          >
            {vaultFeedback.msg}
          </div>
        )}
      </div>

      {/* ZK Trait Bounty Claim Panel for Data Providers */}
      <div
        id="donor-zk-bounty-panel"
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "var(--radius-md)",
          padding: "14px 20px",
          marginBottom: "18px"
        }}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px", marginBottom: "10px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <CpuChipIcon size={18} color="#10b981" />
            <span style={{ fontSize: "13px", fontWeight: 700, color: "var(--text-primary)" }}>
              {t("zkPanelTitle")} ({zkBounties.length})
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <input
              id="donor-zk-witness-input"
              type="password"
              autoComplete="off"
              className="field-input"
              style={{ width: "220px", height: "30px", fontSize: "11px", fontFamily: "var(--font-mono)" }}
              placeholder={t("zkWitnessPlaceholder")}
              aria-label={t("zkWitnessPlaceholder")}
              value={zkWitnessSecret}
              onChange={(e) => setZkWitnessSecret(e.target.value)}
            />
            <button
              id="donor-zk-external-toggle"
              type="button"
              className={`btn-terminal ${useExternalZkProof ? "btn-terminal-primary" : "btn-terminal-ghost"}`}
              style={{ height: "30px", fontSize: "11px", padding: "0 10px" }}
              onClick={() => setUseExternalZkProof((prev) => !prev)}
            >
              <span>{t("zkExternalProofToggle")}</span>
            </button>
            <button
              id="donor-refresh-bounties-btn"
              type="button"
              className="btn-terminal btn-terminal-ghost"
              style={{ height: "30px", fontSize: "11px", padding: "0 10px" }}
              title={t("adminRefreshTelemetry")}
              onClick={loadDonorZkBounties}
            >
              <RefreshSpinIcon size={12} />
              <span>{t("adminRefreshTelemetry")}</span>
            </button>
          </div>
        </div>
        <div
          style={{
            marginBottom: "10px",
            display: "flex",
            alignItems: "center",
            gap: "10px",
            flexWrap: "wrap",
            padding: "8px 12px",
            borderRadius: "var(--radius-sm)",
            border: "1px solid var(--border-subtle)",
            background: "var(--bg-input)"
          }}
        >
          <label
            htmlFor="donor-zk-dataset-select"
            className="field-label"
            style={{ fontSize: "11px", marginBottom: 0, whiteSpace: "nowrap" }}
          >
            {t("zkDatasetSelectLabel")}
          </label>
          <select
            id="donor-zk-dataset-select"
            className="field-select"
            style={{ flex: "1 1 260px", height: "30px", fontSize: "11px", fontFamily: "var(--font-mono)" }}
            aria-label={t("zkDatasetSelectLabel")}
            value={zkDatasetRawHash}
            onChange={(e) => setZkDatasetRawHash(e.target.value)}
          >
            <option value="">{t("zkDatasetSelectNone")}</option>
            {myDatasets
              .filter((d) => d.rawDataHash && /^0x[0-9a-fA-F]{64}$/.test(d.rawDataHash))
              .map((d) => (
                <option key={d.dataId} value={d.rawDataHash}>
                  #{d.dataId} {d.geneSymbol || d.gene} ({d.rawDataHash.slice(0, 12)}...{d.rawDataHash.slice(-6)})
                </option>
              ))}
          </select>
        </div>
        {useExternalZkProof && (
          <div style={{ marginBottom: "10px", padding: "10px 12px", borderRadius: "var(--radius-sm)", border: "1px solid var(--border-subtle)", background: "var(--bg-input)" }}>
            <label htmlFor="donor-zk-proof-json-input" className="field-label" style={{ fontSize: "11px", marginBottom: "6px", display: "block" }}>
              {t("zkExternalProofToggle")}
            </label>
            <textarea
              id="donor-zk-proof-json-input"
              rows={4}
              className="field-input"
              style={{ width: "100%", fontFamily: "var(--font-mono)", fontSize: "11px", padding: "8px", resize: "vertical" }}
              placeholder={t("zkExternalProofPlaceholder")}
              aria-label={t("zkExternalProofToggle")}
              value={externalZkProofJson}
              onChange={(e) => setExternalZkProofJson(e.target.value)}
            />
            <div style={{ fontSize: "10.5px", color: "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "4px" }}>
              {t("zkExternalProofHint")}
            </div>
          </div>
        )}
        {zkBounties.some((b) => b.isAttested) && (
          <div style={{ marginBottom: "10px", padding: "10px 12px", borderRadius: "var(--radius-sm)", border: "1px solid var(--border-subtle)", background: "var(--bg-input)", display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "flex-end" }}>
            <div style={{ flex: "1 1 260px" }}>
              <label htmlFor="donor-zk-lab-sig-input" className="field-label" style={{ fontSize: "11px", marginBottom: "4px", display: "block" }}>
                {t("zkLabSignatureLabel")}
              </label>
              <input
                id="donor-zk-lab-sig-input"
                type="text"
                className="field-input"
                style={{ width: "100%", height: "30px", fontSize: "11px", fontFamily: "var(--font-mono)" }}
                placeholder={t("zkLabSignaturePlaceholder")}
                aria-label={t("zkLabSignatureLabel")}
                value={zkLabSignature}
                onChange={(e) => setZkLabSignature(e.target.value)}
              />
            </div>
            <div style={{ flex: "0 1 190px" }}>
              <label htmlFor="donor-zk-lab-deadline-input" className="field-label" style={{ fontSize: "11px", marginBottom: "4px", display: "block" }}>
                {t("zkLabDeadlineLabel")}
              </label>
              <input
                id="donor-zk-lab-deadline-input"
                type="number"
                className="field-input"
                style={{ width: "100%", height: "30px", fontSize: "11px", fontFamily: "var(--font-mono)" }}
                placeholder="1795000000"
                aria-label={t("zkLabDeadlineLabel")}
                value={zkAttestationDeadline}
                onChange={(e) => setZkAttestationDeadline(e.target.value)}
              />
            </div>
            {account && zkWitnessSecret.trim() && (
              <div
                id="donor-zk-commitment-preview"
                style={{
                  flex: "1 1 100%",
                  display: "flex",
                  flexDirection: "column",
                  gap: "6px",
                  paddingTop: "6px",
                  borderTop: "1px dashed var(--border-subtle)"
                }}
              >
                <div style={{ fontSize: "10.5px", color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>
                  {t("zkCommitmentPreviewLabel")}
                </div>
                {zkBounties
                  .filter((b) => b.isAttested)
                  .map((b) => {
                    let commHex = null;
                    try {
                      commHex = computeDonorWitnessCommitment(account, b.targetTraitId, zkWitnessSecret.trim());
                    } catch {
                      return null;
                    }
                    return (
                      <div
                        key={`comm-${b.bountyId}`}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: "8px",
                          padding: "4px 8px",
                          borderRadius: "4px",
                          background: "var(--bg-surface)",
                          border: "1px solid var(--border-subtle)",
                          fontFamily: "var(--font-mono)",
                          fontSize: "11px"
                        }}
                      >
                        <span
                          id={`donor-zk-commitment-val-${b.bountyId}`}
                          style={{ color: "var(--accent-cyan-light)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                          title={commHex}
                        >
                          #{b.bountyId}: {commHex}
                        </span>
                        <button
                          id={`btn-copy-zk-commitment-${b.bountyId}`}
                          type="button"
                          className="btn-terminal btn-terminal-ghost"
                          style={{ height: "24px", fontSize: "10.5px", padding: "0 8px", flexShrink: 0 }}
                          onClick={() => {
                            if (navigator.clipboard?.writeText) {
                              Promise.resolve(navigator.clipboard.writeText(commHex))
                                .then(() => showToast(t("copiedToast")))
                                .catch(() => {});
                            }
                          }}
                        >
                          {t("zkCopyCommitmentBtn")}
                        </button>
                      </div>
                    );
                  })}
              </div>
            )}
          </div>
        )}
        {zkBounties.length === 0 ? (
          <div style={{ fontSize: "11.5px", color: "var(--text-secondary)", fontFamily: "var(--font-mono)" }}>
            {t("zkNoBountiesOpen")}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {zkBounties.map((b) => (
              <div
                key={b.bountyId}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  flexWrap: "wrap",
                  gap: "10px",
                  padding: "8px 12px",
                  borderRadius: "var(--radius-sm)",
                  border: "1px solid var(--border-subtle)",
                  background: "var(--bg-input)"
                }}
              >
                <div style={{ fontSize: "12px" }}>
                  <div style={{ fontWeight: 700, color: "var(--text-primary)", display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                    <span>#{b.bountyId} {b.traitDescription}</span>
                    {b.isAttested && (
                      <span
                        className="status-badge-chip badge-active"
                        style={{ fontSize: "10px", padding: "2px 8px", borderRadius: "12px", fontFamily: "var(--font-mono)", fontWeight: 600 }}
                      >
                        {t("zkAttestedBadge")}
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "2px" }}>
                    +{b.rewardPerClaim} $GENO | {b.currentClaims}/{b.maxClaims} {t("adminClaimsUnit")} | TraitHash: {b.targetTraitId.slice(0, 12)}...
                    {b.isAttested && b.requiredAttestor
                      ? ` | ${t("zkAttestorPrefix")} ${b.requiredAttestor.slice(0, 8)}...${b.requiredAttestor.slice(-4)}`
                      : ""}
                  </div>
                </div>
                <button
                  id={`btn-claim-zk-bounty-${b.bountyId}`}
                  type="button"
                  className={`btn-terminal ${b.claimed ? "btn-terminal-ghost" : "btn-terminal-success"}`}
                  style={{ height: "30px", fontSize: "11.5px", padding: "0 12px" }}
                  disabled={!b.isActive || b.claimed || claimingBountyId === b.bountyId}
                  onClick={() => handleClaimZkBounty(b)}
                >
                  <CheckCircleIcon size={12} color="#10b981" />
                  <span>
                    {b.claimed
                      ? t("zkBountyClaimedBtn")
                      : claimingBountyId === b.bountyId
                      ? "..."
                      : `${t("zkProveAndClaimPrefix")} +${b.rewardPerClaim} $GENO`}
                  </span>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {postMintIpfsNotice && (postMintIpfsNotice.ipfsStatus === "missing" || postMintIpfsNotice.ipfsStatus === "unverified") && (
        <div
          id="vault-post-mint-ipfs-warning-banner"
          role="status"
          style={{
            marginBottom: "14px",
            padding: "10px 14px",
            borderRadius: "var(--radius-sm)",
            border: "1px solid rgba(245, 158, 11, 0.45)",
            background: "rgba(245, 158, 11, 0.1)",
            color: "var(--accent-amber-text)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "12px",
            fontSize: "12px",
            fontWeight: 600
          }}
        >
          <span>
            {postMintIpfsNotice.dataId !== null && postMintIpfsNotice.dataId !== undefined ? `#${postMintIpfsNotice.dataId}: ` : ""}
            {postMintIpfsNotice.ipfsStatus === "missing"
              ? (() => {
                  const s = t("appPublishIpfsMissing");
                  return s && s !== "appPublishIpfsMissing"
                    ? s
                    : language === "vi"
                      ? "Đã đăng ký on-chain, dữ liệu IPFS chưa khả dụng"
                      : "Registered on-chain, IPFS data unavailable";
                })()
              : (() => {
                  const s = t("appPublishIpfsUnverified");
                  return s && s !== "appPublishIpfsUnverified"
                    ? s
                    : language === "vi"
                      ? "Đã đăng ký on-chain, chưa xác minh được trạng thái IPFS"
                      : "Registered on-chain, IPFS status could not be verified";
                })()}
          </span>
          <button
            type="button"
            className="btn-terminal btn-terminal-ghost"
            style={{ height: "24px", minHeight: "24px", padding: "0 8px", fontSize: "11px" }}
            aria-label={t("toastCloseLabel")}
            onClick={() => {
              setPostMintIpfsNotice(null);
              try {
                window.sessionStorage?.removeItem("GENO_POST_MINT_IPFS_STATUS");
              } catch {}
            }}
          >
            <CloseCrossIcon size={11} />
          </button>
        </div>
      )}

      <div className="vault-section-title">
        <DataOwnerShieldIcon size={18} color="#38bdf8" />
        <span style={{ fontSize: "14px", fontWeight: 700 }}>{t("vaultTitle")}</span>
      </div>

      <div
        className="terminal-table-container"
        tabIndex="0"
        role="region"
        aria-label={t("vaultTitle") || "Patient sovereign vault table"}
      >
        <table className="terminal-table">
          <thead>
            <tr>
              <th className="col-id">{t("vaultColId")}</th>
              <th>{t("vaultColTarget")}</th>
              <th>{t("vaultColAncestryRegion")}</th>
              <th>{t("vaultColPrice")}</th>
              <th>{t("vaultColAccessRoyalty")}</th>
              <th>{t("vaultColStatus")}</th>
              <th style={{ textAlign: "right", paddingRight: "18px" }}>{t("vaultColControls")}</th>
            </tr>
          </thead>
          <tbody>
            {vaultDatasets.map((d) => {
              const royaltyView = computeWalletDatasetRoyalty(d, account);
              return (
              <tr key={d.dataId}>
                <td className="col-id">#{d.tokenId}</td>
                <td>
                  <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>
                    {getLocalizedTitle ? getLocalizedTitle(d, language) : d.disease}
                  </div>
                  <div style={{ fontFamily: "var(--font-mono)", fontSize: "11px", color: "var(--accent-cyan-light)" }}>
                    {d.gene}
                  </div>
                  <div style={{ fontFamily: "var(--font-mono)", fontSize: "10.5px", color: "var(--text-muted)", marginTop: "2px" }}>
                    {d.artifactHashCount || 1}/3 {t("licensedArtifactHashes")} • {d.blindTagCount || 0} {t("vaultTagsSummary")} • {t("licensedReusesLabel")} {d.reuseCount || 0}
                  </div>
                </td>
                <td>
                  <div>
                    <span className="chrom-chip" style={{ fontSize: "11px", padding: "2px 6px" }}>
                      {d.format || "N/A"}
                    </span>
                    <span style={{ fontSize: "11px", color: "var(--text-secondary)", marginLeft: "6px" }}>
                      {d.ancestry || d.region || "N/A"}
                    </span>
                  </div>
                </td>
                <td>
                  {royaltyView.isCurrentNftOwner && editingPriceDataId === d.dataId ? (
                    <div style={{ display: "flex", alignItems: "center", gap: "4px" }}>
                      <input
                        type="text"
                        inputMode="decimal"
                        value={newPriceInput}
                        placeholder="GENO"
                        aria-label={t("tableColPrice")}
                        onChange={(e) => setNewPriceInput(e.target.value)}
                        style={{
                          width: "70px",
                          padding: "2px 6px",
                          background: "var(--bg-input)",
                          border: "1px solid var(--border-strong)",
                          color: "var(--text-primary)",
                          fontFamily: "var(--font-mono)",
                          fontSize: "12px",
                          borderRadius: "4px"
                        }}
                      />
                      <button
                        type="button"
                        className="btn-terminal btn-terminal-success"
                        style={{ padding: "2px 6px", minWidth: "24px", minHeight: "24px", height: "24px" }}
                        onClick={() => handleSavePrice(d.dataId)}
                        title={t("confirm")}
                        aria-label={t("confirm")}
                      >
                        <CheckCircleIcon size={12} color="var(--accent-emerald-text)" />
                      </button>
                      <button
                        type="button"
                        className="btn-terminal btn-terminal-ghost"
                        style={{ padding: "2px 6px", minWidth: "24px", minHeight: "24px", height: "24px" }}
                        onClick={() => setEditingPriceDataId(null)}
                        title={t("cancel")}
                        aria-label={t("cancel")}
                      >
                        <CloseCrossIcon size={11} color="var(--text-secondary)" />
                      </button>
                    </div>
                  ) : (
                    <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <span style={{ fontFamily: "var(--font-mono)", fontWeight: 700, color: "var(--text-primary)" }}>{d.price} $GENO</span>
                      {royaltyView.isCurrentNftOwner && d.status === "Active" && (
                        <button
                          type="button"
                          className="btn-terminal btn-terminal-ghost"
                          style={{ padding: "2px 4px", minWidth: "24px", minHeight: "24px", height: "24px" }}
                          onClick={() => handleStartEditPrice(d)}
                          title={t("btnEditPrice")}
                          aria-label={t("btnEditPrice")}
                        >
                          <EditPencilIcon size={11} color="var(--accent-cyan)" />
                        </button>
                      )}
                    </div>
                  )}
                </td>
                <td>
                  <div style={{ fontFamily: "var(--font-mono)", fontSize: "12px", color: "var(--text-primary)" }}>
                    {d.accessCount} {t("purchasesCount")}
                  </div>
                  {royaltyView.royaltySyncStatus === "error" || royaltyView.walletEarnedGeno === null ? (
                    <div
                      className="royalty-sync-error-label"
                      style={{ fontSize: "11px", color: "var(--accent-rose-text, #f43f5e)", fontWeight: 600 }}
                    >
                      {t("royaltySyncErrorLabel")}
                    </div>
                  ) : (
                    <>
                      <div style={{ fontSize: "11px", color: "var(--accent-amber-text)" }}>
                        +{royaltyView.walletEarnedGeno.toFixed(1)} {t("earnedRoyalty")} ({Number(((d.royaltyBps ?? 1000) / 100).toFixed(2))}%)
                      </div>
                      {royaltyView.datasetTotalRoyaltyGeno > 0 && !royaltyView.isOriginalCreator && (
                        <div style={{ fontSize: "10px", color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>
                          {t("vaultDatasetTotalRoyalty")}: {royaltyView.datasetTotalRoyaltyGeno.toFixed(1)} $GENO
                        </div>
                      )}
                    </>
                  )}
                </td>
                <td>
                  <span
                    className={`status-badge-chip ${
                      d.status === "Active"
                        ? "badge-active"
                        : d.status === "Paused"
                        ? "badge-paused"
                        : "badge-revoked"
                    }`}
                  >
                    {d.status === "Active" ? t("statusActive") : d.status === "Paused" ? t("statusPaused") : t("statusRevoked")}
                  </span>
                </td>
                <td style={{ textAlign: "right", paddingRight: "18px" }}>
                  {!royaltyView.isCurrentNftOwner ? (
                    <span
                      style={{
                        fontSize: "11px",
                        color: "var(--accent-amber-text)",
                        fontFamily: "var(--font-mono)",
                        display: "inline-block"
                      }}
                    >
                      {t("vaultCreatorRoyaltyStreamBadge")}
                    </span>
                  ) : (
                  <div className="action-cell-btns" style={{ justifyContent: "flex-end", gap: "6px", flexWrap: "wrap", maxWidth: "380px", marginLeft: "auto" }}>
                    {d.status === "Active" && (
                      <>
                        <button
                          id={`btn-vault-grant-${d.dataId}`}
                          className="btn-terminal btn-terminal-ghost"
                          onClick={() => setGrantModalData(d)}
                          title={t("btnGrantAccess")}
                          style={{ fontSize: "12px", height: "30px" }}
                          type="button"
                        >
                          <span>{t("btnGrantAccess")}</span>
                        </button>
                        <button
                          className="btn-terminal btn-terminal-ghost"
                          onClick={() => setDispatchModalData(d)}
                          title={t("btnDispatchCapsule")}
                          style={{ fontSize: "12px", height: "30px" }}
                          type="button"
                        >
                          <span>{t("btnDispatchCapsule")}</span>
                        </button>
                        <button
                          id={`btn-vault-tags-${d.dataId}`}
                          type="button"
                          className="btn-terminal btn-terminal-ghost"
                          title={t("modalBlindTagsTitle")}
                          style={{ fontSize: "12px", height: "30px" }}
                          onClick={() => {
                            setTagsModalData(d);
                            const freshSessionMap = loadBlindTagsFromSession(account);
                            setSavedTagsByDataId(freshSessionMap);
                            const persisted = freshSessionMap[d.dataId] || savedTagsByDataId[d.dataId] || null;
                            if (persisted && Array.isArray(persisted.entries)) {
                              setTagEntries(persisted.entries);
                              // F-09 / PRIV-03: Preserve persisted private cohort salt; never default to public salt
                              setTagSaltInput(persisted.salt || "");
                            } else {
                              const rawGeneCandidate = String(d.geneSymbol || d.gene || "").trim();
                              const cleanGeneCandidate = isNonPlaceholderBlindValue(rawGeneCandidate)
                                ? rawGeneCandidate.split(/[\s(/,:]/)[0]
                                : "";
                              const baseEntries = [
                                { key: "format", value: String(d.format || "VCF v4.2") },
                                { key: "platform", value: String(d.platform || "") },
                                { key: "gene", value: cleanGeneCandidate },
                                { key: "disease", value: String(d.disease || "") },
                                { key: "trait", value: String(d.disease || d.traitEn || "") },
                                ...(d.clinicalSignificance ? [{ key: "trait", value: String(d.clinicalSignificance) }] : []),
                                { key: "hpo", value: String(d.hpoTerm || "").split(/\s/)[0] },
                                { key: "ancestry", value: String(d.ancestry || d.region || "") },
                                { key: "rsid", value: String(d.rsId || "") }
                              ].filter((it) => isNonPlaceholderBlindValue(it.value));
                              setTagEntries(baseEntries);
                              setTagSaltInput("");
                            }
                            setTagKeyInput("gene");
                            setTagValInput("");
                          }}
                        >
                          <span>{t("vaultBtnTags")}</span>
                        </button>
                        <button
                          id={`btn-vault-worker-${d.dataId}`}
                          type="button"
                          className="btn-terminal btn-terminal-ghost"
                          title={t("workerAuthLabel")}
                          style={{ fontSize: "12px", height: "30px" }}
                          onClick={() => setWorkerModalData(d)}
                        >
                          <span>{t("vaultBtnWorker")}</span>
                        </button>
                        <button
                          className="btn-terminal btn-terminal-ghost"
                          onClick={() => onUpdateStatus?.(d.dataId, 1)}
                          title={t("btnPause")}
                          style={{ fontSize: "12px", height: "30px" }}
                          type="button"
                        >
                          <span>{t("btnPause")}</span>
                        </button>
                        <button
                          className="btn-terminal btn-terminal-danger"
                          onClick={() => onUpdateStatus?.(d.dataId, 2)}
                          title={t("btnRevoke")}
                          style={{ fontSize: "12px", height: "30px" }}
                          type="button"
                        >
                          <span>{t("btnRevoke")}</span>
                        </button>
                      </>
                    )}
                    {d.status !== "Revoked" && (
                      <>
                        <button
                          id={`btn-vault-handoff-${d.dataId}`}
                          type="button"
                          className="btn-terminal btn-terminal-ghost"
                          title={t("vaultBtnOwnerHandoffTitle")}
                          style={{ fontSize: "12px", height: "30px" }}
                          onClick={() => {
                            setHandoffNextOwnerInput("");
                            setHandoffModalData(d);
                          }}
                        >
                          <span>{t("vaultBtnOwnerHandoff")}</span>
                        </button>
                        <button
                          id={`btn-vault-dispatcher-${d.dataId}`}
                          type="button"
                          className={`btn-terminal ${dispatcherDisabledMap[d.dataId] ? "btn-terminal-danger" : "btn-terminal-ghost"}`}
                          disabled={busyDispatcherId === d.dataId}
                          title={t("vaultDispatcherToggleTitle")}
                          style={{ fontSize: "12px", height: "30px" }}
                          data-dispatcher-disabled={dispatcherDisabledMap[d.dataId] ? "true" : "false"}
                          onClick={() => handleToggleDispatcherOptOut(d.dataId)}
                        >
                          <span>{dispatcherDisabledMap[d.dataId] ? t("vaultDispatcherOff") : t("vaultDispatcherOn")}</span>
                        </button>
                      </>
                    )}
                    <button
                      id={`btn-vault-escrow-${d.dataId}`}
                      type="button"
                      className="btn-terminal btn-terminal-ghost"
                      title={t("btnReleaseEscrow")}
                      style={{ fontSize: "12px", height: "30px" }}
                      onClick={async () => {
                        const myModalSeq = ++escrowModalSeqRef.current;
                        setEscrowModalData(d);
                        setDetectedEscrows([]);
                        setEscrowBuyerInput("");
                        setLoadingEscrows(true);
                        try {
                          if (contracts?.registry) {
                            const evs = await queryFilterChunked(
                              contracts.registry,
                              contracts.registry.filters.EscrowDeposited(d.dataId),
                              getDeploymentStartBlock(),
                              "latest"
                            );
                            if (escrowModalSeqRef.current !== myModalSeq) return;
                            const rpcProvider =
                              contracts.provider ||
                              contracts.registry.runner?.provider ||
                              contracts.registry.runner;
                            const latestBlock =
                              typeof rpcProvider?.getBlock === "function"
                                ? await rpcProvider.getBlock("latest").catch(() => null)
                                : null;
                            if (escrowModalSeqRef.current !== myModalSeq) return;
                            const modalChainNowSec = latestBlock?.timestamp ? Number(latestBlock.timestamp) : Math.floor(Date.now() / 1000);
                            setEscrowModalNowSec(modalChainNowSec);
                            const seen = new Set();
                            const uniqueBuyers = [];
                            for (const ev of evs) {
                              const bAddr = ev.args?.buyer;
                              if (!bAddr || seen.has(bAddr.toLowerCase())) continue;
                              seen.add(bAddr.toLowerCase());
                              uniqueBuyers.push(bAddr);
                            }
                            const checked = await runWithConcurrency(
                              uniqueBuyers,
                              async (bAddr) => {
                                if (escrowModalSeqRef.current !== myModalSeq) return null;
                                const dep = await contracts.registry.escrowDeposits(d.dataId, bAddr);
                                if (escrowModalSeqRef.current !== myModalSeq) return null;
                                if (dep && dep.amount > 0n && !dep.released && !dep.refunded) {
                                  const [disp, isManual, rawLockDeadline] = await Promise.all([
                                    contracts.registry.escrowDisputed(d.dataId, bAddr).catch(() => false),
                                    contracts.registry.manualEscrowRelease?.(d.dataId, bAddr).catch(() => false),
                                    contracts.registry.getEscrowLockDeadline?.(d.dataId, bAddr).catch(() => null)
                                  ]);
                                  if (escrowModalSeqRef.current !== myModalSeq) return null;
                                  const fallbackDeadline = Number(dep.depositTime) + Number(dep.disputeWindow) + (isManual ? 7 * 86400 : 0);
                                  const resolvedDeadline =
                                    rawLockDeadline !== null && rawLockDeadline !== undefined && BigInt(rawLockDeadline) > 0n
                                      ? Number(rawLockDeadline)
                                      : fallbackDeadline;
                                  const delivered = Boolean(dep.capsuleDelivered);
                                  const disputed = Boolean(disp);
                                  return {
                                    buyer: bAddr,
                                    delivered,
                                    disputed,
                                    manualExtension: Boolean(isManual),
                                    deadline: resolvedDeadline
                                  };
                                }
                                return null;
                              },
                              6
                            );
                            const found = checked.filter(Boolean);
                            if (escrowModalSeqRef.current !== myModalSeq) return;
                            setDetectedEscrows(found);
                            if (found.length > 0) setEscrowBuyerInput(found[0].buyer);
                          }
                        } catch {} finally {
                          if (escrowModalSeqRef.current === myModalSeq) {
                            setLoadingEscrows(false);
                          }
                        }
                      }}
                    >
                      <span>{t("vaultBtnEscrow")}</span>
                    </button>
                    {d.status === "Paused" && (
                      <>
                        <button
                          className="btn-terminal btn-terminal-success"
                          onClick={() => onUpdateStatus?.(d.dataId, 0)}
                          title={t("btnResume")}
                          style={{ fontSize: "12px", height: "30px" }}
                          type="button"
                        >
                          <span>{t("btnResume")}</span>
                        </button>
                        <button
                          className="btn-terminal btn-terminal-danger"
                          onClick={() => onUpdateStatus?.(d.dataId, 2)}
                          title={t("btnRevoke")}
                          style={{ fontSize: "12px", height: "30px" }}
                          type="button"
                        >
                          <span>{t("btnRevoke")}</span>
                        </button>
                      </>
                    )}
                    {d.status === "Revoked" && (
                      <>
                        <span style={{ fontSize: "12px", color: "var(--text-disabled)", fontStyle: "italic" }}>
                          {t("statusRevoked")}
                        </span>
                        <button
                          id={`btn-vault-rotate-${d.dataId}`}
                          type="button"
                          className="btn-terminal btn-terminal-primary"
                          title={t("vaultBtnRotateRevokedTitle")}
                          style={{ fontSize: "12px", height: "30px" }}
                          onClick={() => {
                            setRotateSeqTextInput("");
                            setRotateModalData(d);
                          }}
                        >
                          <RefreshSpinIcon size={12} />
                          <span>{t("vaultBtnRotateRevoked")}</span>
                        </button>
                      </>
                    )}
                  </div>
                  )}
                </td>
              </tr>
              );
            })}
            {vaultDatasets.length === 0 && (
              <tr>
                <td
                  colSpan={7}
                  style={{
                    textAlign: "center",
                    padding: "48px 20px",
                    color: "var(--text-muted)",
                    fontFamily: "var(--font-mono)"
                  }}
                >
                  {t("vaultEmptyMsg")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Modal: Grant Direct Access */}
      {grantModalData && (
        <div className="terminal-modal-backdrop" onClick={() => setGrantModalData(null)}>
          <div
            ref={grantModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-label={`${t("modalGrantTitle")}${grantModalData.dataId}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar">
              <div className="modal-title-left">
                <UserPlusIcon size={16} color="var(--accent-emerald)" />
                <span>{t("modalGrantTitle")}{grantModalData.dataId}</span>
              </div>
              <button type="button" className="modal-close-btn" onClick={() => setGrantModalData(null)} title={t("close")} aria-label={t("close")}>
                <CloseCrossIcon size={16} />
              </button>
            </div>
            <div className="modal-body">
              <p style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: "1.5" }}>
                {t("modalGrantDesc")}
              </p>
              <div className="spec-box">
                <div className="spec-box-label">{t("modalTargetDataset")}</div>
                <div className="spec-box-val" style={{ color: "var(--text-primary)", fontWeight: 600 }}>
                  {(getLocalizedTitle ? getLocalizedTitle(grantModalData, language) : grantModalData.disease)} ({grantModalData.gene})
                </div>
              </div>
              <div>
                <label className="field-label" htmlFor="input-grant-recipient">
                  {t("modalRecipientLabel")}
                </label>
                <input
                  id="input-grant-recipient"
                  type="text"
                  className="field-input"
                  placeholder="0x0000000000000000000000000000000000000000"
                  value={grantRecipient}
                  onChange={(e) => setGrantRecipient(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer-bar">
              <button type="button" className="btn-terminal btn-terminal-ghost" onClick={() => setGrantModalData(null)}>
                {t("cancel")}
              </button>
              <button type="button" className="btn-terminal btn-terminal-success" onClick={handleExecuteGrant}>
                <CheckCircleIcon size={12} color="var(--accent-emerald)" />
                <span>{t("btnGrantDirectEvm")}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Dispatch RSA-OAEP Capsule */}
      {dispatchModalData && (
        <div className="terminal-modal-backdrop" onClick={() => setDispatchModalData(null)}>
          <div
            ref={dispatchModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-label={`${t("modalDispatchTitle")}${dispatchModalData.dataId}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar">
              <div className="modal-title-left">
                <SendPaperIcon size={16} color="var(--accent-cyan)" />
                <span>{t("modalDispatchTitle")}{dispatchModalData.dataId}</span>
              </div>
              <button type="button" className="modal-close-btn" onClick={() => setDispatchModalData(null)} title={t("close")} aria-label={t("close")}>
                <CloseCrossIcon size={16} color="var(--text-muted)" />
              </button>
            </div>
            <div className="modal-body">
              <p style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: "1.5" }}>
                {t("modalDispatchDesc")}
              </p>
              <div className="spec-box">
                <div className="spec-box-label">{t("modalTargetDataset")}</div>
                <div className="spec-box-val" style={{ color: "var(--text-primary)", fontWeight: 600 }}>
                  {(getLocalizedTitle ? getLocalizedTitle(dispatchModalData, language) : dispatchModalData.disease)} ({dispatchModalData.gene})
                </div>
              </div>
              <div>
                <label className="field-label" htmlFor="input-dispatch-recipient">
                  {t("modalBuyerLabel")}
                </label>
                <input
                  id="input-dispatch-recipient"
                  type="text"
                  className="field-input"
                  placeholder="0x0000000000000000000000000000000000000000"
                  value={dispatchRecipient}
                  onChange={(e) => setDispatchRecipient(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer-bar">
              <button type="button" className="btn-terminal btn-terminal-ghost" onClick={() => setDispatchModalData(null)}>
                {t("cancel")}
              </button>
              <button type="button" className="btn-terminal btn-terminal-primary" onClick={handleExecuteDispatch}>
                <SendPaperIcon size={12} />
                <span>{t("btnPackageCapsuleEvm")}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Authorize / Revoke Delegated Capsule Worker */}
      {workerModalData && (
        <div className="terminal-modal-backdrop" onClick={() => setWorkerModalData(null)}>
          <div
            ref={workerModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-label={`${t("workerAuthLabel")} #${workerModalData.dataId}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar">
              <div className="modal-title-left">
                <WalletKeyIcon size={16} color="#a855f7" />
                <span>{t("workerAuthLabel")} #{workerModalData.dataId}</span>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                title={t("close")}
                aria-label={t("close")}
                onClick={() => setWorkerModalData(null)}
              >
                <CloseCrossIcon size={16} color="var(--text-muted)" />
              </button>
            </div>
            <div className="modal-body">
              <label htmlFor="input-vault-worker-addr" className="field-label">
                {t("modalWorkerAddrLabel")}
              </label>
              <input
                id="input-vault-worker-addr"
                type="text"
                className="field-input"
                placeholder="0x0000000000000000000000000000000000000000"
                aria-label={t("modalWorkerAddrLabel")}
                value={workerAddressInput}
                onChange={(e) => setWorkerAddressInput(e.target.value)}
              />
            </div>
            <div className="modal-footer-bar">
              <button
                id="btn-confirm-worker-revoke"
                type="button"
                className="btn-terminal btn-terminal-ghost"
                title={t("workerRevokeBtn")}
                onClick={async () => {
                  const cleanWorker = String(workerAddressInput || "").trim();
                  if (!ethers.isAddress(cleanWorker)) {
                    showToast(t("vaultErrInvalidAddress"), "error");
                    return;
                  }
                  const ok = await onAuthorizeWorker?.(workerModalData.dataId, cleanWorker, false);
                  if (ok) setWorkerModalData(null);
                }}
              >
                <span>{t("workerRevokeBtn")}</span>
              </button>
              <button
                id="btn-confirm-worker-auth"
                type="button"
                className="btn-terminal btn-terminal-primary"
                title={t("workerAuthBtn")}
                onClick={async () => {
                  const cleanWorker = String(workerAddressInput || "").trim();
                  if (!ethers.isAddress(cleanWorker)) {
                    showToast(t("vaultErrInvalidAddress"), "error");
                    return;
                  }
                  const ok = await onAuthorizeWorker?.(workerModalData.dataId, cleanWorker, true);
                  if (ok) setWorkerModalData(null);
                }}
              >
                <span>{t("workerAuthBtn")}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Update On-Chain Blinded Search Tags */}
      {tagsModalData && (
        <div className="terminal-modal-backdrop" onClick={() => setTagsModalData(null)}>
          <div
            ref={tagsModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-label={`${t("modalBlindTagsTitle")} #${tagsModalData.dataId}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar">
              <div className="modal-title-left">
                <SealedCipherIcon size={16} color="#818cf8" />
                <span>{t("modalBlindTagsTitle")} #{tagsModalData.dataId}</span>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                title={t("close")}
                aria-label={t("close")}
                onClick={() => setTagsModalData(null)}
              >
                <CloseCrossIcon size={16} color="var(--text-muted)" />
              </button>
            </div>
            <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div>
                <div className="field-label" style={{ marginBottom: "6px" }}>
                  {`${t("vaultBlindTagsQueued")} (${tagEntries.length}/16)`}
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", padding: "8px", borderRadius: "6px", border: "1px solid var(--border-subtle)", background: "var(--bg-input)", minHeight: "38px" }}>
                  {tagEntries.map((entry, idx) => (
                    <span
                      key={`${entry.key}-${entry.value}-${idx}`}
                      style={{ display: "inline-flex", alignItems: "center", gap: "6px", padding: "3px 8px", borderRadius: "4px", background: "var(--bg-surface)", border: "1px solid var(--border-strong)", fontSize: "11px", fontFamily: "var(--font-mono)" }}
                    >
                      <span>{entry.key}:{entry.value.length > 22 ? `${entry.value.slice(0, 22)}...` : entry.value}</span>
                      <button
                        type="button"
                        className="icon-copy-btn"
                        title={t("vaultRemoveTagTitle")}
                        aria-label={t("vaultRemoveTagTitle")}
                        onClick={() => setTagEntries((prev) => prev.filter((_, i) => i !== idx))}
                      >
                        <CloseCrossIcon size={10} />
                      </button>
                    </span>
                  ))}
                </div>
              </div>
              <div style={{ display: "flex", gap: "8px", alignItems: "flex-end", flexWrap: "wrap" }}>
                <div style={{ flex: "0 0 135px" }}>
                  <label htmlFor="input-vault-tag-key" className="field-label">
                    {t("blindSearchKey")}
                  </label>
                  <select
                    id="input-vault-tag-key"
                    className="field-select"
                    aria-label={t("blindSearchKey")}
                    value={tagKeyInput}
                    onChange={(e) => setTagKeyInput(e.target.value)}
                  >
                    <option value="gene">gene</option>
                    <option value="disease">disease</option>
                    <option value="trait">trait</option>
                    <option value="hpo">hpo</option>
                    <option value="ancestry">ancestry</option>
                    <option value="rsid">rsid</option>
                    <option value="format">format</option>
                    <option value="platform">platform</option>
                  </select>
                </div>
                <div style={{ flex: 1, minWidth: "160px" }}>
                  <label htmlFor="input-vault-tag-val" className="field-label">
                    {t("blindSearchVal")}
                  </label>
                  <input
                    id="input-vault-tag-val"
                    type="text"
                    className="field-input"
                    placeholder={t("blindSearchVal")}
                    aria-label={t("blindSearchVal")}
                    value={tagValInput}
                    onChange={(e) => setTagValInput(e.target.value)}
                  />
                </div>
                <button
                  id="btn-add-blind-tag-item"
                  type="button"
                  className="btn-terminal btn-terminal-ghost"
                  style={{ height: "36px", padding: "0 12px", fontSize: "12px" }}
                  title={t("vaultAddTagTitle")}
                  onClick={() => {
                    const v = tagValInput.trim();
                    if (!v || tagEntries.length >= 16) return;
                    setTagEntries((prev) => [...prev, { key: tagKeyInput.trim() || "gene", value: v }]);
                    setTagValInput("");
                  }}
                >
                  <span>{t("vaultAddTagBtn")}</span>
                </button>
              </div>
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                  <label htmlFor="input-vault-tag-salt" className="field-label" style={{ marginBottom: 0 }}>
                    {t("blindSaltLabel")}
                  </label>
                  <button
                    id="btn-generate-private-blind-salt"
                    type="button"
                    className="btn-terminal btn-terminal-ghost"
                    style={{ height: "26px", fontSize: "11px", padding: "0 8px" }}
                    onClick={() => setTagSaltInput(generatePrivateBlindSalt())}
                  >
                    <span>{t("blindSaltGenerateBtn")}</span>
                  </button>
                </div>
                <input
                  id="input-vault-tag-salt"
                  type="text"
                  className="field-input"
                  placeholder={t("blindSaltPlaceholder")}
                  aria-label={t("blindSaltLabel")}
                  value={tagSaltInput}
                  onChange={(e) => setTagSaltInput(e.target.value)}
                />
                {(!tagSaltInput.trim() || tagSaltInput.trim() === DEFAULT_PUBLIC_COHORT_SALT) ? (
                  <p
                    id="blind-salt-public-warning"
                    style={{
                      marginTop: "6px",
                      fontSize: "11px",
                      lineHeight: "1.45",
                      color: "var(--accent-amber-text, #92400e)",
                    }}
                  >
                    {t("blindSaltPublicWarning")}
                  </p>
                ) : (
                  <div style={{ marginTop: "8px" }}>
                    <label htmlFor="input-share-cohort-researcher" className="field-label" style={{ fontSize: "11px", marginBottom: "4px" }}>
                      {t("cohortSearchShareLabel")}
                    </label>
                    <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                      <input
                        id="input-share-cohort-researcher"
                        type="text"
                        className="field-input"
                        style={{ flex: 1, height: "32px", fontSize: "11.5px", fontFamily: "var(--font-mono)" }}
                        placeholder="0x..."
                        aria-label={t("cohortSearchShareLabel")}
                        value={shareResearcherAddr}
                        onChange={(e) => setShareResearcherAddr(e.target.value)}
                      />
                      <button
                        id="btn-wrap-cohort-search-key"
                        type="button"
                        className="btn-terminal btn-terminal-ghost"
                        style={{ height: "32px", padding: "0 10px", fontSize: "11px", whiteSpace: "nowrap" }}
                        onClick={async () => {
                          try {
                            const envJson = await buildResearcherCohortSearchEnvelope({
                              cohortSalt: tagSaltInput.trim(),
                              cohortId: tagsModalData.dataId,
                              researcherAddress: shareResearcherAddr.trim(),
                              contracts
                            });
                            setSharedSearchEnvelope(envJson);
                            try {
                              await navigator?.clipboard?.writeText?.(envJson);
                            } catch {}
                            showToast?.(t("cohortSearchEnvelopeCopied"), "success");
                          } catch (err) {
                            showToast?.(err?.shortMessage || err?.message || String(err), "error");
                          }
                        }}
                      >
                        <span>{t("cohortSearchShareBtn")}</span>
                      </button>
                    </div>
                    {sharedSearchEnvelope && (
                      <input
                        id="output-cohort-search-envelope"
                        type="text"
                        readOnly
                        className="field-input"
                        aria-label={t("cohortSearchShareBtn")}
                        style={{ marginTop: "6px", height: "30px", fontSize: "10.5px", fontFamily: "var(--font-mono)" }}
                        value={sharedSearchEnvelope}
                        onFocus={(e) => e.target.select()}
                      />
                    )}
                  </div>
                )}
              </div>
            </div>
            <div className="modal-footer-bar">
              <button
                type="button"
                className="btn-terminal btn-terminal-ghost"
                title={t("cancel")}
                onClick={() => {
                  setSharedSearchEnvelope("");
                  setTagsModalData(null);
                }}
              >
                {t("cancel")}
              </button>
              <button
                id="btn-confirm-blind-tags"
                type="button"
                className="btn-terminal btn-terminal-primary"
                title={t("confirm")}
                onClick={async () => {
                  const finalEntries = [...tagEntries];
                  if (tagValInput.trim() && finalEntries.length < 16) {
                    finalEntries.push({ key: tagKeyInput.trim() || "gene", value: tagValInput.trim() });
                  }
                  const seenPair = new Set();
                  const dedupedEntries = [];
                  for (const it of finalEntries) {
                    const k = String(it.key || "").trim();
                    const v = String(it.value || "").trim();
                    if (!k || !v) continue;
                    const pairKey = `${k}\u0000${v}`;
                    if (seenPair.has(pairKey)) continue;
                    seenPair.add(pairKey);
                    dedupedEntries.push({ key: k, value: v });
                    if (dedupedEntries.length >= 16) break;
                  }
                  const submitAccount = account;
                  const targetDataId = tagsModalData.dataId;
                  const existingPersisted =
                    loadBlindTagsFromSession(submitAccount)[targetDataId] || savedTagsByDataId[targetDataId] || null;
                  const cleanSalt = tagSaltInput.trim();
                  if (!cleanSalt && existingPersisted?.customSaltUsed && existingPersisted?.salt) {
                    showToast?.(t("blindSaltCustomRequiredErr"), "error");
                    return;
                  }
                  const submitSalt = cleanSalt || generatePrivateBlindSalt();
                  const customSaltUsed = submitSalt !== DEFAULT_PUBLIC_COHORT_SALT;
                  const uniqueHex = Array.from(
                    new Set(
                      dedupedEntries.map((it) => {
                        const isPubKey = PUBLIC_BLIND_TRAIT_KEYS.has(String(it.key || "").toLowerCase());
                        const traitSalt = isPubKey && !cleanSalt ? DEFAULT_PUBLIC_COHORT_SALT : submitSalt;
                        return computeBlindTagHex(it.key, it.value, traitSalt);
                      })
                    )
                  );
                  if (submitAccount) {
                    try {
                      await persistCohortBlindSaltAsync(submitAccount, String(targetDataId), submitSalt, dedupedEntries);
                    } catch (saltErr) {
                      showToast?.(saltErr?.message || String(saltErr), "error");
                      return;
                    }
                  }
                  const ok = await onUpdateBlindTags?.(targetDataId, uniqueHex);
                  if (ok) {
                    if (
                      activeAccountRef.current &&
                      submitAccount &&
                      activeAccountRef.current.toLowerCase() === submitAccount.toLowerCase()
                    ) {
                      const savedRecord = { entries: dedupedEntries, salt: submitSalt, customSaltUsed };
                      const sessionSnapshot = loadBlindTagsFromSession(submitAccount);
                      const nextSessionMap = {
                        ...sessionSnapshot,
                        [targetDataId]: savedRecord
                      };
                      saveBlindTagsToSession(submitAccount, nextSessionMap);
                      setSavedTagsByDataId((prev) => ({ ...prev, [targetDataId]: savedRecord }));
                      setSharedSearchEnvelope("");
                      setTagsModalData(null);
                    }
                  }
                }}
              >
                <span>{t("confirm")} ({tagEntries.length + (tagValInput.trim() ? 1 : 0)})</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Seller Post-Window Release Escrow */}
      {escrowModalData && (
        <div className="terminal-modal-backdrop" onClick={() => setEscrowModalData(null)}>
          <div
            ref={escrowModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-label={`${t("modalReleaseEscrowTitle")}${escrowModalData.dataId}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar">
              <div className="modal-title-left">
                <GenoTokenIcon size={16} color="var(--accent-emerald-text)" />
                <span>{t("modalReleaseEscrowTitle")}{escrowModalData.dataId}</span>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                title={t("close")}
                aria-label={t("close")}
                onClick={() => setEscrowModalData(null)}
              >
                <CloseCrossIcon size={16} color="var(--text-secondary)" />
              </button>
            </div>
            <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <p style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: "1.5" }}>
                {t("modalReleaseEscrowDesc")}
              </p>
              <div>
                <div className="spec-box-label" style={{ marginBottom: "6px" }}>{t("modalActiveEscrowsLabel")}</div>
                {detectedEscrows.length === 0 ? (
                  <div style={{ fontSize: "11px", color: "var(--text-secondary)", fontFamily: "var(--font-mono)" }}>
                    {t("modalNoActiveEscrows")}
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                    {detectedEscrows.map((e) => (
                      <button
                        key={e.buyer}
                        type="button"
                        className="btn-terminal btn-terminal-ghost"
                        style={{ justifyContent: "space-between", fontSize: "11px", height: "30px", width: "100%" }}
                        onClick={() => setEscrowBuyerInput(e.buyer)}
                      >
                        <span style={{ fontFamily: "var(--font-mono)" }}>
                          {e.buyer.slice(0, 10)}...{e.buyer.slice(-6)}
                          {e.deadline ? ` (${new Date(e.deadline * 1000).toLocaleString()}${e.manualExtension ? ` · ${t("escrowManualExtTag")}` : ""})` : ""}
                        </span>
                        <span>
                          {e.disputed ? t("escrowDisputedActive") : e.delivered ? t("escrowStatusDelivered") : t("escrowPendingDelivery")}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <div>
                <label htmlFor="input-release-escrow-buyer" className="field-label">
                  {t("modalReleaseBuyerLabel")}
                </label>
                <input
                  id="input-release-escrow-buyer"
                  type="text"
                  className="field-input"
                  placeholder="0x0000000000000000000000000000000000000000"
                  aria-label={t("modalReleaseBuyerLabel")}
                  value={escrowBuyerInput}
                  onChange={(e) => setEscrowBuyerInput(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer-bar">
              <button
                type="button"
                className="btn-terminal btn-terminal-ghost"
                onClick={() => setEscrowModalData(null)}
              >
                {t("cancel")}
              </button>
              <button
                id={`btn-release-escrow-${escrowModalData.dataId}`}
                type="button"
                className="btn-terminal btn-terminal-primary"
                disabled={
                  busyEscrowRelease ||
                  loadingEscrows ||
                  Boolean(
                    detectedEscrows.find(
                      (e) =>
                        e.buyer.toLowerCase() === escrowBuyerInput.trim().toLowerCase() &&
                        !(e.delivered && !e.disputed && escrowModalNowSec >= e.deadline)
                    )
                  )
                }
                onClick={async () => {
                  const targetBuyer = escrowBuyerInput.trim();
                  if (!ethers.isAddress(targetBuyer)) {
                    showToast(t("vaultErrInvalidAddress"), "error");
                    return;
                  }
                  setBusyEscrowRelease(true);
                  try {
                    if (onReleaseEscrow) {
                      await onReleaseEscrow(escrowModalData.dataId, targetBuyer);
                    } else {
                      const activeSigner = signer || (await getProviderAndSigner?.())?.signer;
                      await releaseEscrowSvc({ dataId: escrowModalData.dataId, buyer: targetBuyer, signer: activeSigner });
                      showToast?.(t("escrowReleasedSuccess") || "Escrow released successfully!");
                      await fetchOnChainDatasets?.(account);
                    }
                    setEscrowModalData(null);
                  } catch (err) {
                    if (!onReleaseEscrow) {
                      showToast?.((err.shortMessage || err.message), "error");
                    }
                  } finally {
                    setBusyEscrowRelease(false);
                  }
                }}
              >
                <span>{busyEscrowRelease ? "..." : t("btnExecuteReleaseEscrow")}</span>
              </button>
            </div>
          </div>
        </div>
      )}
      {/* Modal: Secondary NFT Owner DEK Handoff Capsule (F19 / NEW-CRITIC-01) */}
      {handoffModalData && (
        <div className="terminal-modal-backdrop" onClick={() => setHandoffModalData(null)}>
          <div
            id="modal-owner-handoff"
            ref={handoffModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-label={`${t("modalOwnerHandoffTitle")}${handoffModalData.dataId}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar">
              <div className="modal-title-left">
                <WalletKeyIcon size={16} color="var(--accent-cyan)" />
                <span>{t("modalOwnerHandoffTitle")}{handoffModalData.dataId}</span>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                title={t("close")}
                aria-label={t("close")}
                onClick={() => setHandoffModalData(null)}
              >
                <CloseCrossIcon size={16} color="var(--text-secondary)" />
              </button>
            </div>
            <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <p style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: "1.5", margin: 0 }}>
                {t("modalOwnerHandoffDesc")}
              </p>
              <div
                style={{
                  fontSize: "11px",
                  lineHeight: "1.45",
                  color: "var(--accent-amber-text)",
                  padding: "8px 10px",
                  borderRadius: "6px",
                  border: "1px solid var(--border-subtle)",
                  background: "var(--bg-input)"
                }}
              >
                {t("ownerHandoffPendingEscrowNote")}
              </div>
              <div>
                <label htmlFor="input-owner-handoff-address" className="field-label">
                  {t("modalOwnerHandoffAddrLabel")}
                </label>
                <input
                  id="input-owner-handoff-address"
                  type="text"
                  className="field-input"
                  placeholder="0x0000000000000000000000000000000000000000"
                  aria-label={t("modalOwnerHandoffAddrLabel")}
                  value={handoffNextOwnerInput}
                  onChange={(e) => setHandoffNextOwnerInput(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer-bar">
              <button
                type="button"
                className="btn-terminal btn-terminal-ghost"
                onClick={() => setHandoffModalData(null)}
              >
                {t("cancel")}
              </button>
              <button
                id={`btn-confirm-handoff-${handoffModalData.dataId}`}
                type="button"
                className="btn-terminal btn-terminal-primary"
                disabled={busyHandoff}
                onClick={async () => {
                  const targetNext = handoffNextOwnerInput.trim();
                  if (!ethers.isAddress(targetNext) || targetNext === ethers.ZeroAddress) {
                    showToast(t("vaultErrInvalidAddress"), "error");
                    return;
                  }
                  setBusyHandoff(true);
                  try {
                    const ok = await onStoreOwnerHandoff?.({
                      dataId: handoffModalData.dataId,
                      nextOwnerAddress: targetNext,
                      rawCid: handoffModalData.rawCid,
                    });
                    if (ok) {
                      setHandoffModalData(null);
                      setHandoffNextOwnerInput("");
                    }
                  } finally {
                    setBusyHandoff(false);
                  }
                }}
              >
                <span>{busyHandoff ? "..." : t("btnConfirmOwnerHandoff")}</span>
              </button>
            </div>
          </div>
        </div>
      )}
      {/* Modal: Post-Revocation DEK Rotation & Successor Mint (PRIV-04 / F-12) */}
      {rotateModalData && (
        <div className="terminal-modal-backdrop" onClick={() => setRotateModalData(null)}>
          <div
            id="modal-rotate-revoked"
            ref={rotateModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-label={`${t("modalRotateRevokedTitle")}${rotateModalData.dataId}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar">
              <div className="modal-title-left">
                <RefreshSpinIcon size={16} color="var(--accent-cyan)" />
                <span>{t("modalRotateRevokedTitle")}{rotateModalData.dataId}</span>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                title={t("close")}
                aria-label={t("close")}
                onClick={() => setRotateModalData(null)}
              >
                <CloseCrossIcon size={16} color="var(--text-secondary)" />
              </button>
            </div>
            <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <p style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: "1.5", margin: 0 }}>
                {t("modalRotateRevokedDesc")}
              </p>
              <div
                style={{
                  fontSize: "11px",
                  lineHeight: "1.45",
                  color: "var(--accent-amber-text)",
                  padding: "8px 10px",
                  borderRadius: "6px",
                  border: "1px solid var(--border-subtle)",
                  background: "var(--bg-input)"
                }}
              >
                {t("revokePhysicalLimitDisclosure")}
              </div>
              <div>
                <label htmlFor="input-rotate-seq-text" className="field-label">
                  {t("modalRotateSeqTextLabel")}
                </label>
                <textarea
                  id="input-rotate-seq-text"
                  className="field-input"
                  rows={5}
                  placeholder={t("modalRotateSeqTextPlaceholder")}
                  aria-label={t("modalRotateSeqTextLabel")}
                  value={rotateSeqTextInput}
                  onChange={(e) => setRotateSeqTextInput(e.target.value)}
                  style={{ fontFamily: "var(--font-mono)", fontSize: "11px", resize: "vertical" }}
                />
              </div>
            </div>
            <div className="modal-footer-bar">
              <button
                type="button"
                className="btn-terminal btn-terminal-ghost"
                onClick={() => setRotateModalData(null)}
              >
                {t("cancel")}
              </button>
              <button
                id={`btn-confirm-rotate-${rotateModalData.dataId}`}
                type="button"
                className="btn-terminal btn-terminal-primary"
                disabled={busyRotate}
                onClick={async () => {
                  const seqText = String(rotateSeqTextInput || "").trim();
                  if (!seqText) {
                    showToast(t("vaultRotateSeqRequiredErr"), "error");
                    return;
                  }
                  setBusyRotate(true);
                  try {
                    const activeSigner = signer || (await getProviderAndSigner?.())?.signer;
                    const rotRes = await rotateRevokedDatasetEncryption({
                      revokedDataId: rotateModalData.dataId,
                      autoRevokeIfNeeded: false,
                      rawFileText: seqText,
                      subjectId: `DONOR_ROT_${rotateModalData.dataId}`,
                      disease: rotateModalData.disease || rotateModalData.traitEn || "",
                      geneSymbol: rotateModalData.geneSymbol || rotateModalData.gene || "",
                      hpoCode: rotateModalData.hpoTerm || "",
                      format: rotateModalData.format || "VCF v4.2",
                      ancestryRegion: rotateModalData.ancestry || rotateModalData.region || "",
                      priceGeno: String(rotateModalData.priceFormatted || rotateModalData.price || "50"),
                      durationDays: String(rotateModalData.durationDays || 30),
                      royaltyBps: Number(rotateModalData.royaltyBps ?? 1000),
                      account,
                      signer: activeSigner,
                      contracts,
                      researcherKeyPair,
                      dataset: rotateModalData,
                      registryAddress: contracts?.registry?.target || contractAddresses.GenomicsRegistry
                    });
                    showToast(`${t("vaultRotateSuccessToast")}${rotRes.rotatedDataId})`);
                    setRotateModalData(null);
                    setRotateSeqTextInput("");
                    await fetchOnChainDatasets?.(account);
                  } catch (err) {
                    showToast(err?.shortMessage || err?.message || "Key rotation failed.", "error");
                  } finally {
                    setBusyRotate(false);
                  }
                }}
              >
                <span>{busyRotate ? "..." : t("btnConfirmRotateRevoked")}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}