#!/usr/bin/env python3
import argparse
import json
import pathlib
import time


def main() -> None:
    parser = argparse.ArgumentParser(description="Write Fortress CI metrics for Prometheus")
    parser.add_argument("--trivy-json", required=True)
    parser.add_argument("--risk-gate-json", required=True)
    parser.add_argument("--out", default="/var/lib/fortress-metrics/fortress.prom")
    args = parser.parse_args()

    trivy = json.loads(pathlib.Path(args.trivy_json).read_text(encoding="utf-8"))
    gate = json.loads(pathlib.Path(args.risk_gate_json).read_text(encoding="utf-8"))

    high_count = 0
    critical_count = 0
    for res in trivy.get("Results", []):
        for vuln in res.get("Vulnerabilities", []) or []:
            sev = (vuln.get("Severity") or "").upper()
            if sev == "HIGH":
                high_count += 1
            elif sev == "CRITICAL":
                critical_count += 1

    allowed = 1 if gate.get("decision") == "ALLOW" else 0
    sbom_components = int(gate.get("sbom_components") or 0)
    ts = int(time.time())

    lines = [
        "# HELP fortress_risk_gate_allowed Whether RiskGate allowed the artifact (1=ALLOW, 0=BLOCK/WARN).",
        "# TYPE fortress_risk_gate_allowed gauge",
        f"fortress_risk_gate_allowed {allowed}",
        "# HELP fortress_image_vulns Image vulnerability count by severity.",
        "# TYPE fortress_image_vulns gauge",
        f'fortress_image_vulns{{severity="HIGH"}} {high_count}',
        f'fortress_image_vulns{{severity="CRITICAL"}} {critical_count}',
        "# HELP fortress_sbom_components Number of components found in CycloneDX SBOM.",
        "# TYPE fortress_sbom_components gauge",
        f"fortress_sbom_components {sbom_components}",
        "# HELP fortress_last_run_timestamp_seconds Unix timestamp of last metrics update.",
        "# TYPE fortress_last_run_timestamp_seconds gauge",
        f"fortress_last_run_timestamp_seconds {ts}",
        "",
    ]

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
