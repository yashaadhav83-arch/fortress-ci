#!/usr/bin/env python3
"""Read-only triage summary for Fortress CI Trivy and RiskGate outputs."""

import argparse
import json
from collections import Counter
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize Trivy + RiskGate findings")
    parser.add_argument("--trivy-json", required=True, help="Path to Trivy JSON report")
    parser.add_argument("--risk-gate-json", required=True, help="Path to RiskGate JSON output")
    args = parser.parse_args()

    trivy_data = json.loads(Path(args.trivy_json).read_text(encoding="utf-8"))
    gate_data = json.loads(Path(args.risk_gate_json).read_text(encoding="utf-8"))

    sev_counts = Counter()
    fixable_counts = Counter()
    top_packages = Counter()

    for result in trivy_data.get("Results", []):
        for vuln in result.get("Vulnerabilities") or []:
            sev = str(vuln.get("Severity", "UNKNOWN")).upper()
            sev_counts[sev] += 1
            pkg = vuln.get("PkgName", "unknown")
            top_packages[pkg] += 1
            if vuln.get("FixedVersion"):
                fixable_counts[sev] += 1

    print(f"Decision: {gate_data.get('decision', 'UNKNOWN')}")
    print(f"SBOM Components: {gate_data.get('sbom_components', 0)}")
    print(f"HIGH: {sev_counts['HIGH']} (fixable: {fixable_counts['HIGH']})")
    print(f"CRITICAL: {sev_counts['CRITICAL']} (fixable: {fixable_counts['CRITICAL']})")

    if top_packages:
        packages_str = ", ".join(f"{name} ({count})" for name, count in top_packages.most_common(5))
        print(f"Top affected packages: {packages_str}")

    if gate_data.get("reasons"):
        print("Gate notes: " + "; ".join(str(r) for r in gate_data["reasons"]))


if __name__ == "__main__":
    main()
