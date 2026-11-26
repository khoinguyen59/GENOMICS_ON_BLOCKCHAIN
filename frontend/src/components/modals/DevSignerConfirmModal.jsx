import React from "react";
import { AlertTriangleIcon, CloseCrossIcon } from "../icons/GenoIcons";
import { useWeb3 } from "../../context/Web3Context";
import { useLanguage } from "../../context/LanguageContext";
import { useModalFocusTrap } from "../../hooks/useModalFocusTrap";

export default function DevSignerConfirmModal() {
  const {
    showDevSignerModal,
    confirmDevSignerConnect,
    cancelDevSignerConnect
  } = useWeb3();
  const { t } = useLanguage();
  const modalRef = useModalFocusTrap(showDevSignerModal, cancelDevSignerConnect);

  if (!showDevSignerModal) return null;

  return (
    <div className="terminal-modal-backdrop" onClick={cancelDevSignerConnect}>
      <div
        ref={modalRef}
        tabIndex={-1}
        id="dev-signer-confirm-modal"
        className="terminal-modal-window"
        role="dialog"
        aria-modal="true"
        aria-labelledby="dev-signer-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header-bar" role="region" aria-label={t("devSignerModalTitle")}>
          <div className="modal-title-left">
            <AlertTriangleIcon size={16} color="var(--accent-amber-text)" />
            <h2
              id="dev-signer-modal-title"
              style={{ fontSize: "14px", fontWeight: 700, margin: 0, padding: 0, display: "inline" }}
            >
              {t("devSignerModalTitle")}
            </h2>
          </div>
          <button
            type="button"
            className="modal-close-btn"
            onClick={cancelDevSignerConnect}
            title={t("close")}
            aria-label={t("close")}
          >
            <CloseCrossIcon size={16} color="var(--text-secondary)" />
          </button>
        </div>

        <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <p style={{ fontSize: "13px", color: "var(--text-primary)", lineHeight: "1.5", margin: 0 }}>
            {t("devSignerModalDesc")}
          </p>
          <div
            role="note"
            style={{
              padding: "10px 12px",
              borderRadius: "6px",
              background: "#78350f",
              color: "#ffffff",
              border: "1px solid #f59e0b",
              fontSize: "12px",
              fontWeight: 600,
              lineHeight: "1.45"
            }}
          >
            {t("devSignerModalWarn")}
          </div>
        </div>

        <div className="modal-footer-bar">
          <button
            id="btn-cancel-dev-signer"
            type="button"
            className="btn-terminal btn-terminal-ghost"
            style={{ minHeight: "34px" }}
            onClick={cancelDevSignerConnect}
          >
            {t("cancel")}
          </button>
          <button
            id="btn-confirm-dev-signer"
            type="button"
            className="btn-terminal btn-terminal-primary"
            style={{ minHeight: "34px" }}
            onClick={confirmDevSignerConnect}
          >
            {t("devSignerConfirmBtn")}
          </button>
        </div>
      </div>
    </div>
  );
}
