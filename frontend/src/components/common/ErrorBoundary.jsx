import React from "react";
import { AlertTriangleIcon, RefreshSpinIcon } from "../icons/GenoIcons";

function resolveSafeLang() {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const saved = window.localStorage.getItem("geno_lang");
      if (saved === "en" || saved === "vi") return saved;
    }
  } catch {
    // Ignore restricted storage environments
  }
  return "vi";
}

export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: "" };
    this.handleReset = this.handleReset.bind(this);
    this.handleReload = this.handleReload.bind(this);
  }

  static getDerivedStateFromError(error) {
    let msg = "";
    try {
      msg = typeof error?.message === "string" ? error.message : "";
    } catch {
      msg = "";
    }
    return { hasError: true, errorMessage: msg };
  }

  componentDidCatch(error, info) {
    console.error("[GenoChain ErrorBoundary] Unhandled render exception:", error, info?.componentStack || "");
  }

  handleReset() {
    this.setState({ hasError: false, errorMessage: "" });
  }

  handleReload() {
    if (typeof window !== "undefined" && window.location) {
      window.location.reload();
    }
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const lang = resolveSafeLang();
    const title =
      lang === "en"
        ? "Unexpected Interface Error Recovered"
        : "Đã Khôi Phục Lỗi Giao Diện Ngoài Dự Kiến";
    const subtitle =
      lang === "en"
        ? "A malformed payload or unexpected runtime state interrupted rendering. Your local cryptographic vault and on-chain assets remain safe."
        : "Dữ liệu không đúng định dạng hoặc trạng thái runtime ngoài dự kiến vừa làm gián đoạn hiển thị. Két khóa cục bộ và tài sản on-chain của bạn vẫn an toàn.";
    const retryLabel = lang === "en" ? "Retry View" : "Thử Hiển Thị Lại";
    const reloadLabel = lang === "en" ? "Reload Application" : "Tải Lại Ứng Dụng";

    return (
      <div
        role="alert"
        aria-live="assertive"
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "24px",
          background: "var(--bg-canvas, #0b1120)",
          color: "var(--text-primary, #f8fafc)",
        }}
      >
        <div
          style={{
            maxWidth: "520px",
            width: "100%",
            padding: "24px",
            borderRadius: "12px",
            border: "1px solid var(--border-subtle, #334155)",
            background: "var(--bg-surface, #111827)",
            boxShadow: "0 12px 32px rgba(0, 0, 0, 0.28)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "12px" }}>
            <AlertTriangleIcon size={22} color="#f59e0b" />
            <h1 style={{ fontSize: "18px", fontWeight: 700, margin: 0 }}>{title}</h1>
          </div>
          <p style={{ fontSize: "14px", lineHeight: 1.55, color: "var(--text-secondary, #cbd5e1)", margin: "0 0 16px" }}>
            {subtitle}
          </p>
          {this.state.errorMessage ? (
            <pre
              style={{
                fontSize: "12px",
                padding: "10px 12px",
                borderRadius: "8px",
                background: "var(--bg-elevated, #1e293b)",
                color: "var(--text-secondary, #cbd5e1)",
                overflowX: "auto",
                margin: "0 0 16px",
                whiteSpace: "pre-wrap",
                wordBreak: "break-word",
              }}
            >
              {this.state.errorMessage.slice(0, 280)}
            </pre>
          ) : null}
          <div style={{ display: "flex", flexWrap: "wrap", gap: "10px" }}>
            <button
              type="button"
              onClick={this.handleReset}
              className="btn-terminal btn-terminal-primary"
              style={{ minHeight: "36px", minWidth: "120px", display: "inline-flex", alignItems: "center", gap: "6px" }}
            >
              <RefreshSpinIcon size={15} />
              <span>{retryLabel}</span>
            </button>
            <button
              type="button"
              onClick={this.handleReload}
              className="btn-terminal btn-terminal-ghost"
              style={{ minHeight: "36px", minWidth: "140px", display: "inline-flex", alignItems: "center", gap: "6px" }}
            >
              <span>{reloadLabel}</span>
            </button>
          </div>
        </div>
      </div>
    );
  }
}
