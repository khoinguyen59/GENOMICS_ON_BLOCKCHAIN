import React, { useState, useEffect, useRef } from "react";
import { createPortal } from "react-dom";
import { useWeb3 } from "../../context/Web3Context";
import { useLanguage } from "../../context/LanguageContext";
import { useTheme } from "../../context/ThemeContext";
import { useDatasets } from "../../context/DatasetContext";
import { useModalFocusTrap } from "../../hooks/useModalFocusTrap";
import {
  GenoTokenIcon,
  SearchGlassIcon,
  CloseCrossIcon
} from "../icons/GenoIcons";

/**
 * OpenSea OS2 Sticky Top Bar
 * Matches https://opensea.io top header:
 * - Left: Search OpenSea input with "/" shortcut badge
 * - Right: Sign in / Connected Wallet + User Profile Circle Avatar
 */
export default function Navbar() {
  const {
    userRole,
    setUserRole,
    setDonorTab,
    setResearcherTab,
    account,
    localAccountIndex,
    genoBalance,
    connectWallet,
    disconnectWallet,
    claimFaucet,
    faucetEnabled,
    faucetVoucherRequired,
    showFaucetVoucherModal,
    setShowFaucetVoucherModal,
    showToast
  } = useWeb3();

  const { filterKeyword, setFilterKeyword } = useDatasets();
  const { lang, changeLanguage, t } = useLanguage();
  const { theme, setTheme } = useTheme();
  const [voucherNonce, setVoucherNonce] = useState("");
  const [voucherDeadline, setVoucherDeadline] = useState("");
  const [voucherSignature, setVoucherSignature] = useState("");
  const [submittingVoucher, setSubmittingVoucher] = useState(false);

  const voucherModalRef = useModalFocusTrap(showFaucetVoucherModal, () => setShowFaucetVoucherModal(false));
  const prevVoucherRequiredRef = useRef(faucetVoucherRequired);

  useEffect(() => {
    if (
      showFaucetVoucherModal &&
      (!faucetEnabled || (prevVoucherRequiredRef.current && !faucetVoucherRequired))
    ) {
      setShowFaucetVoucherModal(false);
    }
    prevVoucherRequiredRef.current = faucetVoucherRequired;
  }, [faucetEnabled, faucetVoucherRequired, showFaucetVoucherModal, setShowFaucetVoucherModal]);

  // Global '/' shortcut to focus top navbar search across Researcher, Donor, and Admin portals
  useEffect(() => {
    const handleKeyDown = (e) => {
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      const activeEl = document.activeElement;
      const activeTag = activeEl?.tagName;
      if (
        e.key === "/" &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        !["INPUT", "TEXTAREA", "SELECT"].includes(activeTag) &&
        !activeEl?.isContentEditable
      ) {
        const navSearch = document.getElementById("nav-search-input");
        if (navSearch) {
          e.preventDefault();
          navSearch.focus();
          navSearch.select();
        }
      } else if (
        e.key === "Escape" &&
        (activeEl?.id === "nav-search-input" || activeEl?.id === "input-filter-search")
      ) {
        activeEl.blur();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  const handleSubmitFaucetVoucher = async () => {
    setSubmittingVoucher(true);
    try {
      const res = await claimFaucet({
        voucher: {
          nonce: voucherNonce,
          deadline: voucherDeadline,
          signature: voucherSignature
        }
      });
      if (res?.ok) {
        setVoucherNonce("");
        setVoucherDeadline("");
        setVoucherSignature("");
      }
    } finally {
      setSubmittingVoucher(false);
    }
  };

  return (
    <>
    <header className="os2-top-navbar">
      {/* Left: OpenSea OS2 Search Input */}
      <div className="os2-top-search-wrap">
        <div className="os2-top-search-box">
          <SearchGlassIcon size={16} color="var(--text-muted)" className="os2-search-icon" />
          <input
            id="nav-search-input"
            type="text"
            className="os2-search-input"
            placeholder={t("searchPlaceholderNav")}
            aria-label={t("searchPlaceholderNav")}
            value={filterKeyword}
            onChange={(e) => setFilterKeyword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && userRole !== "researcher") {
                setUserRole("researcher");
                setResearcherTab("catalog");
              }
            }}
          />
          {filterKeyword ? (
            <button
              type="button"
              className="os2-search-clear"
              onClick={() => setFilterKeyword("")}
              title={t("ariaClearSearch")}
              aria-label={t("ariaClearSearch")}
            >
              <CloseCrossIcon size={12} color="var(--text-muted)" />
            </button>
          ) : (
            <kbd className="os2-search-kbd">/</kbd>
          )}
        </div>
      </div>

      {/* Right: Role Switcher, Sign in / Wallet Cluster & Profile Circle */}
      <div className="os2-top-right">
        <div className="os2-role-switch-group" role="group" aria-label={t("ariaRoleSwitcher")}>
          <button
            id="navbar-role-researcher"
            type="button"
            className={`os2-role-btn ${userRole === "researcher" ? "active" : ""}`}
            title={t("roleNavResearcher") || "Researcher"}
            onClick={() => {
              setUserRole("researcher");
              setResearcherTab("catalog");
            }}
          >
            {t("roleNavResearcher") || "Researcher"}
          </button>
          <button
            id="navbar-role-donor"
            type="button"
            className={`os2-role-btn ${userRole === "donor" ? "active" : ""}`}
            title={t("roleNavProvider") || "Provider"}
            onClick={() => {
              setUserRole("donor");
              setDonorTab("upload");
            }}
          >
            {t("roleNavProvider") || "Provider"}
          </button>
          <button
            id="navbar-role-admin"
            type="button"
            className={`os2-role-btn ${userRole === "admin" ? "active" : ""}`}
            title={t("roleNavAdmin") || "Admin"}
            onClick={() => setUserRole("admin")}
          >
            {t("roleNavAdmin") || "Admin"}
          </button>
        </div>

        {account ? (
          <div className="os2-wallet-cluster">
            <button
              id="navbar-faucet-btn"
              type="button"
              className="os2-faucet-btn"
              onClick={() => claimFaucet()}
              disabled={!faucetEnabled}
              aria-disabled={!faucetEnabled}
              title={
                !faucetEnabled
                  ? t("faucetDisabledMsg")
                  : faucetVoucherRequired
                    ? t("faucetVoucherModalTitle")
                    : t("faucetClaimTitle")
              }
            >
              <GenoTokenIcon size={14} color="var(--accent-amber-text)" />
              <span>{t("faucetClaim")}</span>
            </button>

            <div className="os2-wallet-pill">
              {localAccountIndex !== null && (
                <span
                  id="navbar-dev-signer-badge"
                  className="hide-sm"
                  style={{
                    background: "#78350f",
                    color: "#ffffff",
                    border: "1px solid #f59e0b",
                    borderRadius: "4px",
                    padding: "2px 6px",
                    fontSize: "10px",
                    fontWeight: 700,
                    whiteSpace: "nowrap"
                  }}
                >
                  {t("localDevSignerBadge")}
                </span>
              )}
              <span className="os2-wallet-bal">
                <GenoTokenIcon size={13} color="#0086FF" />
                {genoBalance.toLocaleString()} $GENO
              </span>
              <button
                type="button"
                className="os2-wallet-addr"
                onClick={() => {
                  if (navigator.clipboard?.writeText) {
                    Promise.resolve(navigator.clipboard.writeText(account))
                      .then(() => {
                        showToast(t("copiedToast"));
                      })
                      .catch(() => {
                        showToast(lang === "vi" ? "Không có quyền ghi bộ nhớ tạm." : "Clipboard permission denied.", "error");
                      });
                  }
                }}
                title={account}
              >
                {account.substring(0, 6)}...{account.substring(account.length - 4)}
              </button>
            </div>

            <button
              type="button"
              className="os2-disconnect-btn"
              onClick={disconnectWallet}
              title={t("disconnectWallet") || "Disconnect Wallet"}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                <polyline points="16 17 21 12 16 7" />
                <line x1="21" y1="12" x2="9" y2="12" />
              </svg>
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="os2-signin-btn"
            onClick={() => connectWallet()}
          >
            {t("connectWallet")}
          </button>
        )}

        {/* Language & Theme Switchers */}
        <div className="os2-pill-group os2-lang-group" role="group" aria-label={t("ariaLanguageSwitcher")}>
          <button
            id="navbar-lang-vi"
            type="button"
            className={`os2-lang-btn ${lang === "vi" ? "active" : ""}`}
            title={t("langVi")}
            onClick={() => changeLanguage("vi")}
          >
            VI
          </button>
          <button
            id="navbar-lang-en"
            type="button"
            className={`os2-lang-btn ${lang === "en" ? "active" : ""}`}
            title={t("langEn")}
            onClick={() => changeLanguage("en")}
          >
            EN
          </button>
        </div>

        <button
          id="navbar-theme-toggle"
          type="button"
          className="os2-lang-mini-btn"
          title={t("themeToggleTitle")}
          aria-label={t("themeToggleTitle")}
          onClick={() => setTheme(theme === "light" ? "dark" : "light")}
        >
          {theme === "light" ? (
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
            </svg>
          ) : (
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="5" />
              <path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" />
            </svg>
          )}
        </button>

        {/* GenoChain Profile / Sovereign Vault Shortcut */}
        <button
          id="navbar-profile-btn"
          type="button"
          className="os2-profile-avatar-btn"
          title={t("navProfile")}
          aria-label={t("navProfile")}
          onClick={() => {
            if (account && navigator.clipboard?.writeText) {
              Promise.resolve(navigator.clipboard.writeText(account))
                .then(() => showToast(t("profileCopiedMsg")))
                .catch(() => {
                  showToast(lang === "vi" ? "Không có quyền ghi bộ nhớ tạm." : "Clipboard permission denied.", "error");
                });
            }
            setUserRole("donor");
            setDonorTab("vault");
          }}
        >
          <svg viewBox="0 -960 960 960" width="22" height="22" fill="currentColor">
            <path d="M234-276q51-39 114-61.5T480-360q69 0 132 22.5T726-276q35-41 54.5-93T800-480q0-133-93.5-226.5T480-800q-133 0-226.5 93.5T160-480q0 59 19.5 111t54.5 93Zm246-164q-59 0-99.5-40.5T340-580q0-59 40.5-99.5T480-720q59 0 99.5 40.5T620-580q0 59-40.5 99.5T480-440Zm0 360q-83 0-156-31.5T197-197q-54-54-85.5-127T80-480q0-83 31.5-156T197-763q54-54 127-85.5T480-880q83 0 156 31.5T763-763q54 54 85.5 127T880-480q0 83-31.5 156T763-197q-54 54-127 85.5T480-80Z" />
          </svg>
        </button>
      </div>
    </header>

      {/* Voucher-Gated Faucet Claim Modal rendered via Portal to document.body (outside <header> stacking context) */}
      {showFaucetVoucherModal && typeof document !== "undefined" && createPortal(
        <div
          className="terminal-modal-backdrop"
          onClick={() => setShowFaucetVoucherModal(false)}
        >
          <div
            ref={voucherModalRef}
            tabIndex={-1}
            className="terminal-modal-window"
            role="dialog"
            aria-modal="true"
            aria-labelledby="faucet-voucher-modal-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header-bar" role="region" aria-label={t("faucetVoucherModalTitle")}>
              <div className="modal-title-left">
                <GenoTokenIcon size={16} color="var(--accent-amber-text)" />
                <h2 id="faucet-voucher-modal-title" style={{ fontSize: "14px", fontWeight: 700, margin: 0 }}>
                  {t("faucetVoucherModalTitle")}
                </h2>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                title={t("close")}
                aria-label={t("close")}
                onClick={() => setShowFaucetVoucherModal(false)}
              >
                <CloseCrossIcon size={16} color="var(--text-secondary)" />
              </button>
            </div>

            <div className="modal-body" role="region" aria-label={t("faucetVoucherNonceLabel")} style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <p style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: "1.5", margin: 0 }}>
                {t("faucetVoucherModalDesc")}
              </p>
              <div className="form-group-row">
                <div className="form-field" style={{ marginBottom: 0 }}>
                  <label htmlFor="faucet-voucher-nonce-input" className="field-label">
                    {t("faucetVoucherNonceLabel")}
                  </label>
                  <input
                    id="faucet-voucher-nonce-input"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]*"
                    className="field-input"
                    placeholder="1"
                    value={voucherNonce}
                    onChange={(e) => setVoucherNonce(e.target.value)}
                  />
                </div>
                <div className="form-field" style={{ marginBottom: 0 }}>
                  <label htmlFor="faucet-voucher-deadline-input" className="field-label">
                    {t("faucetVoucherDeadlineLabel")}
                  </label>
                  <input
                    id="faucet-voucher-deadline-input"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]*"
                    className="field-input"
                    placeholder="1795000000"
                    value={voucherDeadline}
                    onChange={(e) => setVoucherDeadline(e.target.value)}
                  />
                </div>
              </div>
              <div className="form-field" style={{ marginBottom: 0 }}>
                <label htmlFor="faucet-voucher-sig-input" className="field-label">
                  {t("faucetVoucherSigLabel")}
                </label>
                <input
                  id="faucet-voucher-sig-input"
                  type="text"
                  className="field-input"
                  style={{ fontFamily: "var(--font-mono)", fontSize: "11.5px" }}
                  placeholder="0x..."
                  value={voucherSignature}
                  onChange={(e) => setVoucherSignature(e.target.value)}
                />
              </div>
            </div>

            <div className="modal-footer-bar" role="region" aria-label={t("faucetVoucherSubmitBtn")}>
              <button
                type="button"
                className="btn-terminal btn-terminal-ghost"
                onClick={() => setShowFaucetVoucherModal(false)}
              >
                {t("cancel")}
              </button>
              <button
                id="btn-submit-faucet-voucher"
                type="button"
                className="btn-terminal btn-terminal-primary"
                disabled={submittingVoucher}
                onClick={handleSubmitFaucetVoucher}
              >
                <span>{submittingVoucher ? "..." : t("faucetVoucherSubmitBtn")}</span>
              </button>
            </div>
          </div>
        </div>,
        document.body
      )}
    </>
  );
}