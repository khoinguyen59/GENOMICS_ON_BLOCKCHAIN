import json
import os
import shutil
import subprocess
import sys
import tempfile


def parse_report_file(report_path: str) -> None:
    if not os.path.exists(report_path):
        print(f"[FAIL] Slither JSON report not found: {report_path}")
        sys.exit(1)
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[FAIL] Cannot open Slither JSON report {report_path}: {e}")
        sys.exit(1)

    if not data.get("success", False):
        print(f"[FAIL] Slither execution reported success=false in {report_path}: {data.get('error')}")
        sys.exit(1)

    detectors = data.get("results", {}).get("detectors", [])
    print(f"Report loaded from: {report_path}")
    print(f"Total raw detectors triggered: {len(detectors)}")

    contract_findings = []
    mock_findings = []
    blocking_findings = []
    prod_severity_counts = {"high": 0, "medium": 0, "low": 0, "informational": 0, "optimization": 0}
    mock_severity_counts = {"high": 0, "medium": 0, "low": 0, "informational": 0, "optimization": 0}
    for d in detectors:
        desc = d.get("description", "")
        elements = d.get("elements", [])
        is_our_contract = False
        is_mock_contract = False
        for el in elements:
            src = str(el.get("source_mapping", {}).get("filename_relative", "")).replace("\\", "/")
            if src.startswith("contracts/mocks/"):
                is_mock_contract = True
            elif src.startswith("contracts/"):
                is_our_contract = True
                break
        impact = str(d.get("impact", "")).strip()
        impact_key = impact.lower()
        if is_our_contract:
            finding = {
                "check": d.get("check"),
                "impact": impact,
                "confidence": d.get("confidence"),
                "description": desc,
            }
            contract_findings.append(finding)
            if impact_key in prod_severity_counts:
                prod_severity_counts[impact_key] += 1
            if impact_key in ("high", "medium"):
                blocking_findings.append(finding)
        elif is_mock_contract:
            mock_findings.append({"check": d.get("check"), "impact": impact})
            if impact_key in mock_severity_counts:
                mock_severity_counts[impact_key] += 1

    print(
        f"Production contracts/ severity breakdown: "
        f"High={prod_severity_counts['high']}, Medium={prod_severity_counts['medium']}, "
        f"Low={prod_severity_counts['low']}, Info={prod_severity_counts['informational']}, "
        f"Opt={prod_severity_counts['optimization']}"
    )
    print(
        f"Excluded test mocks (contracts/mocks/) breakdown ({len(mock_findings)} total): "
        f"High={mock_severity_counts['high']}, Medium={mock_severity_counts['medium']}, "
        f"Low={mock_severity_counts['low']}, Info={mock_severity_counts['informational']}"
    )
    print(f"\n--- Findings in production contracts/ ({len(contract_findings)}) ---")
    for i, cf in enumerate(contract_findings, 1):
        print(f"\n[{i}] [{str(cf['impact']).upper()}] Check: {cf['check']} (Confidence: {cf['confidence']})")
        print(cf["description"].strip())

    if blocking_findings:
        print(
            f"\n[FAIL] Detected {len(blocking_findings)} HIGH/MEDIUM-impact Slither finding(s) in production contracts/."
        )
        sys.exit(1)

    print("\n[PASS] Zero HIGH or MEDIUM-impact Slither findings in production contracts/.")


def main():
    if len(sys.argv) >= 2 and str(sys.argv[1]).strip() and str(sys.argv[1]).strip() != "--run":
        parse_report_file(os.path.abspath(sys.argv[1]))
        return

    slither_bin = shutil.which("slither")
    if not slither_bin:
        print("[FAIL] 'slither' executable not found on PATH. Install slither-analyzer or pass an existing JSON report.")
        sys.exit(1)

    with tempfile.TemporaryDirectory(prefix="genochain_slither_") as tmpdir:
        tmp_json = os.path.join(tmpdir, "slither_report.json")
        cmd = [slither_bin, ".", "--exclude-dependencies", "--json", tmp_json]
        print(f"[*] Running Slither static analysis -> temporary report ({os.path.basename(tmp_json)})...")
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not os.path.exists(tmp_json):
            if proc.stdout:
                print(proc.stdout)
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
            print(f"[FAIL] Slither failed to emit JSON report (exit={proc.returncode}).")
            sys.exit(1)
        parse_report_file(tmp_json)


if __name__ == "__main__":
    main()