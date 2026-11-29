import React from "react";
import { useLanguage } from "../../context/LanguageContext";
import { DataOwnerShieldIcon, CheckCircleIcon } from "../../components/icons/GenoIcons";
import LiveTransmissionAudit from "./LiveTransmissionAudit";

export default function PipelineProgressMonitor({
  publishStep,
  liveTransmissionAudit,
  rawFileText,
  royaltyBps = 1000
}) {
  const { t, lang } = useLanguage();
  const executedProbeCount = Number(liveTransmissionAudit?.executedProbeCount ?? 0);
  const leakedBytes = Number(liveTransmissionAudit?.plaintextBytesOverWire ?? 0);
  const _translatedNotYet = t("txAuditNotYetInspected", "Not Yet Inspected");
  const notYetInspectedLabel =
    _translatedNotYet && _translatedNotYet !== "txAuditNotYetInspected"
      ? _translatedNotYet
      : lang === "vi"
        ? "Chưa kiểm tra"
        : "Not Yet Inspected";
  const auditBadgeLabel =
    leakedBytes > 0
      ? t("auditLeakDetectedVal")
      : executedProbeCount === 0
        ? notYetInspectedLabel
        : t("auditPassedBadge");
  const auditBadgeStyle =
    leakedBytes > 0
      ? { display: "inline-flex", alignItems: "center", gap: "4px", color: "var(--accent-rose-text, #f43f5e)", borderColor: "rgba(244, 63, 94, 0.4)", background: "rgba(244, 63, 94, 0.12)" }
      : executedProbeCount === 0
        ? { display: "inline-flex", alignItems: "center", gap: "4px", color: "var(--accent-amber-text)", borderColor: "rgba(245, 158, 11, 0.4)", background: "rgba(245, 158, 11, 0.12)" }
        : { display: "inline-flex", alignItems: "center", gap: "4px" };
  const normalizedPublishStep = Math.max(0, Math.min(3, Number(publishStep || 0)));

  return (
    <div className="studio-panel" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div className="panel-title-bar">
        <div className="panel-title">
          <DataOwnerShieldIcon size={16} color="var(--accent-emerald)" />
          <span>{t("privacyAuditTitle")}</span>
        </div>
        <span className="audit-pass-badge" style={auditBadgeStyle}>
          <CheckCircleIcon size={12} color={leakedBytes > 0 ? "var(--accent-rose-text, #f43f5e)" : executedProbeCount === 0 ? "var(--accent-amber-text)" : "var(--accent-emerald)"} />
          <span>{auditBadgeLabel}</span>
        </span>
      </div>

      {/* Raw Payload Probe Telemetry (isolated from 1/3 -> 2/3 -> 3/3 mint step progress) */}
      <LiveTransmissionAudit
        liveTransmissionAudit={liveTransmissionAudit}
        rawFileText={rawFileText}
        royaltyBps={royaltyBps}
      />

      {/* Pipeline Architecture Summary (1/3 -> 2/3 -> 3/3 Mint Step Progress) */}
      <div className="pipeline-step-list" data-progress-scope="publish-step-pipeline" data-publish-step={normalizedPublishStep}>
        <div
          className="pipeline-step-progress-summary"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            fontFamily: "var(--font-mono)",
            fontSize: "11px",
            fontWeight: 700,
            color: "var(--text-secondary)",
            padding: "2px 4px"
          }}
        >
          <span>{lang === "vi" ? "Tiến độ xuất bản on-chain" : "On-Chain Publish Progress"}</span>
          <span id="pipeline-publish-step-counter">{normalizedPublishStep}/3</span>
        </div>
        <div className="pipeline-step-card">
          <div className="step-card-header">
            <div className="step-number-title">
              <span className="step-idx">1</span>
              <span>{t("step1Title")}</span>
            </div>
            <span
              className={`step-status-chip ${
                normalizedPublishStep >= 1 ? "step-status-ready" : "step-status-idle"
              }`}
            >
              {normalizedPublishStep === 1 ? t("stepRunning") : normalizedPublishStep > 1 ? t("stepCompleted") : t("stepReady")}
            </span>
          </div>
          <div className="step-crypto-detail">
            {t("step1Desc")}
          </div>
        </div>

        <div className="pipeline-step-card">
          <div className="step-card-header">
            <div className="step-number-title">
              <span className="step-idx">2</span>
              <span>{t("step2Title")}</span>
            </div>
            <span
              className={`step-status-chip ${
                normalizedPublishStep >= 2 ? "step-status-ready" : "step-status-idle"
              }`}
            >
              {normalizedPublishStep === 2 ? t("stepRunning") : normalizedPublishStep > 2 ? t("stepCompleted") : t("stepWaiting")}
            </span>
          </div>
          <div className="step-crypto-detail">
            {t("step2Desc")}
          </div>
        </div>

        <div className="pipeline-step-card">
          <div className="step-card-header">
            <div className="step-number-title">
              <span className="step-idx">3</span>
              <span>{t("step3Title")}</span>
            </div>
            <span
              className={`step-status-chip ${
                normalizedPublishStep >= 3 ? "step-status-ready" : "step-status-idle"
              }`}
            >
              {normalizedPublishStep === 3 ? t("stepRunning") : t("stepReady")}
            </span>
          </div>
          <div className="step-crypto-detail">
            {t("step3Desc")}
          </div>
        </div>
      </div>
    </div>
  );
}
