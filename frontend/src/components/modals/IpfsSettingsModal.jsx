import React, { useState } from "react";
import { ServerDriveIcon, CloseCrossIcon } from "../icons/GenoIcons";
import { useWeb3 } from "../../context/Web3Context";
import { useLanguage } from "../../context/LanguageContext";
import { useModalFocusTrap } from "../../hooks/useModalFocusTrap";
import { gcUnreferencedOrphanPins } from "../../services/datasetService";

export default function IpfsSettingsModal() {
  const {
    account,
    contracts,
    showIpfsSettings,
    setShowIpfsSettings,
    pinataJwt,
    pinataDualMode,
    kuboRpc,
    kuboGateway,
    pinataJwtInput,
    setPinataJwtInput,
    pinataDualModeInput,
    setPinataDualModeInput,
    kuboRpcInput,
    setKuboRpcInput,
    kuboGatewayInput,
    setKuboGatewayInput,
    updateIpfsSettings,
    showToast
  } = useWeb3();
  const { t } = useLanguage();
  const [busyGc, setBusyGc] = useState(false);

  // U-03: Route ALL 4 dismiss paths (Escape, backdrop, X, Cancel) through one handler resetting draft inputs
  const handleClose = () => {
    setPinataJwtInput(pinataJwt || "");
    setPinataDualModeInput?.(Boolean(pinataDualMode));
    setKuboRpcInput(kuboRpc || "");
    setKuboGatewayInput(kuboGateway || "");
    setShowIpfsSettings(false);
  };

  const modalRef = useModalFocusTrap(showIpfsSettings, handleClose);

  if (!showIpfsSettings) return null;

  const handleSave = () => {
    try {
      updateIpfsSettings?.(pinataJwtInput, kuboRpcInput, kuboGatewayInput, pinataDualModeInput);
      setShowIpfsSettings(false);
      showToast(t("success") + ": " + t("savePreferences"));
    } catch (err) {
      showToast(err?.message || "Invalid Kubo RPC or Gateway endpoint URL.", "error");
    }
  };

  return (
    <div className="terminal-modal-backdrop" onClick={handleClose}>
      <div
        ref={modalRef}
        tabIndex={-1}
        className="terminal-modal-window"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ipfs-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header-bar" role="region" aria-label={t("ipfsModalTitle") || "IPFS Node Settings"}>
          <div className="modal-title-left">
            <ServerDriveIcon size={16} color="var(--accent-cyan)" />
            <h2 id="ipfs-modal-title" style={{ fontSize: "14px", fontWeight: 700, margin: 0, padding: 0, display: "inline" }}>
              {t("ipfsModalTitle")}
            </h2>
          </div>
          <button
            type="button"
            className="modal-close-btn"
            onClick={handleClose}
            title={t("close")}
            aria-label={t("close") || "Close"}
          >
            <CloseCrossIcon size={16} color="var(--text-secondary)" />
          </button>
        </div>

        <div className="modal-body" role="region" aria-label={t("ipfsNodeConfig") || "IPFS Node Configuration"}>
          <div className="form-field">
            <label htmlFor="input-pinata-jwt" className="field-label">{t("ipfsPinataLabel")}</label>
            <input
              id="input-pinata-jwt"
              type="password"
              aria-label={t("ipfsPinataLabel")}
              className="field-input"
              value={pinataJwtInput}
              onChange={(e) => setPinataJwtInput(e.target.value)}
              placeholder="eyJhbGciOi..."
            />
            <div style={{ fontSize: "11px", color: "var(--text-secondary)", marginTop: "4px" }}>
              {t("ipfsPinataRamOnlyNote")}
            </div>
            <label
              htmlFor="input-pinata-dual-mode"
              style={{ display: "flex", alignItems: "center", gap: "8px", marginTop: "8px", fontSize: "12px", cursor: "pointer", minHeight: "24px" }}
            >
              <input
                id="input-pinata-dual-mode"
                type="checkbox"
                checked={Boolean(pinataDualModeInput)}
                onChange={(e) => setPinataDualModeInput?.(e.target.checked)}
                style={{ minWidth: "24px", minHeight: "24px" }}
              />
              <span>{t("ipfsPinataDualModeLabel")}</span>
            </label>
          </div>

          <div className="form-field">
            <label htmlFor="input-kubo-rpc" className="field-label">{t("ipfsKuboLabel")}</label>
            <input
              id="input-kubo-rpc"
              type="text"
              aria-label={t("ipfsKuboLabel")}
              className="field-input"
              value={kuboRpcInput}
              onChange={(e) => setKuboRpcInput(e.target.value)}
              placeholder={
                typeof __GENOCHAIN_NON_LOCAL_CHAIN__ !== "undefined" && __GENOCHAIN_NON_LOCAL_CHAIN__
                  ? "https://ipfs-api.genochain.example.com"
                  : "http://127.0.0.1:5001"
              }
            />
          </div>

          <div className="form-field">
            <label htmlFor="input-kubo-gateway" className="field-label">{t("ipfsKuboGatewayLabel")}</label>
            <input
              id="input-kubo-gateway"
              type="text"
              aria-label={t("ipfsKuboGatewayLabel")}
              className="field-input"
              value={kuboGatewayInput}
              onChange={(e) => setKuboGatewayInput(e.target.value)}
              placeholder="https://ipfs.genochain.example.com"
            />
          </div>

          <div className="form-field" style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: "12px", marginTop: "4px" }}>
            <button
              id="btn-ipfs-gc-orphans"
              type="button"
              className="btn-terminal btn-terminal-ghost"
              disabled={busyGc || !account}
              style={{ fontSize: "12px", minHeight: "34px", padding: "0 12px" }}
              onClick={async () => {
                if (!account) {
                  showToast(t("vaultErrConnectWallet"), "error");
                  return;
                }
                setBusyGc(true);
                try {
                  const gcRes = await gcUnreferencedOrphanPins({
                    account,
                    registry: contracts?.registry || null,
                    nft: contracts?.nft || null,
                    kuboRpc: (kuboRpcInput || kuboRpc || "").trim() || undefined
                  });
                  showToast(`${t("ipfsGcOrphansDoneToast")}${gcRes?.removed?.length ?? 0}`);
                } catch (err) {
                  showToast(err?.message || "IPFS orphan GC failed.", "error");
                } finally {
                  setBusyGc(false);
                }
              }}
            >
              <span>{busyGc ? "..." : t("ipfsGcOrphansBtn")}</span>
            </button>
            <div style={{ fontSize: "11px", color: "var(--text-secondary)", marginTop: "4px" }}>
              {t("ipfsGcOrphansHint")}
            </div>
          </div>
        </div>

        <div className="modal-footer-bar" role="region" aria-label={t("savePreferences") || "IPFS Settings Actions"}>
          <button type="button" className="btn-terminal btn-terminal-ghost" onClick={handleClose}>
            {t("cancel")}
          </button>
          <button type="button" className="btn-terminal btn-terminal-primary" onClick={handleSave}>
            {t("savePreferences")}
          </button>
        </div>
      </div>
    </div>
  );
}