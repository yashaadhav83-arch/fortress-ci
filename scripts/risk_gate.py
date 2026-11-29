#!/usr/bin/env python3
"""Fortress CI RiskGate: deterministic release decision from scan + provenance inputs."""

import argparse
import json
import sys
from pathlib import Path


def _count_sbom_components(sbom_path: Path) -> tuple[int | None, str | None]:
    raw = sbom_path.read_text(encoding="utf-8").strip()
    if not raw.startswith("{"):
        return None, None
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON in SBOM artifact: {exc.msg}"

    if isinstance(doc.get("components"), list):
        return len(doc["components"]), None
    if isinstance(doc.get("packages"), list):
        return len(doc["packages"]), None
    return 0, None


def evaluate_risk(trivy_json_path: Path, sbom_path: Path, bundle_path: Path, max_high: int, max_crit: int) -> dict:
    reasons: list[str] = []
    decision = "ALLOW"
    sbom_components: int | None = None

    if not sbom_path.exists() or sbom_path.stat().st_size == 0:
        decision = "BLOCK"
        reasons.append(f"Missing or empty SBOM artifact: {sbom_path}")
    else:
        sbom_components, sbom_err = _count_sbom_components(sbom_path)
        if sbom_err:
            decision = "BLOCK"
            reasons.append(sbom_err)
        elif sbom_components == 0:
            decision = "BLOCK"
            reasons.append("SBOM contains zero components")

    if not bundle_path.exists() or bundle_path.stat().st_size == 0:
        decision = "BLOCK"
        reasons.append(f"Missing or empty Sigstore bundle: {bundle_path}")
    else:
        raw_bundle = bundle_path.read_text(encoding="utf-8").strip()
        if raw_bundle.startswith("{"):
            try:
                bundle_doc = json.loads(raw_bundle)
            except json.JSONDecodeError as exc:
                decision = "BLOCK"
                reasons.append(f"Invalid JSON in Sigstore bundle: {exc.msg}")
            else:
                if not ("verificationMaterial" in bundle_doc or "messageSignature" in bundle_doc):
                    decision = "BLOCK"
                    reasons.append("Sigstore bundle missing verificationMaterial or messageSignature")

    if not trivy_json_path.exists():
        decision = "BLOCK"
        reasons.append(f"Missing Trivy JSON report: {trivy_json_path}")
    else:
        try:
            data = json.loads(trivy_json_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            decision = "BLOCK"
            reasons.append(f"Invalid JSON in Trivy report: {exc.msg}")
            data = None

        if data is not None:
            crit_count = 0
            high_count = 0
            for result in data.get("Results", []):
                for vuln in result.get("Vulnerabilities", []) or []:
                    sev = (vuln.get("Severity") or "").upper()
                    if sev == "CRITICAL":
                        crit_count += 1
                    elif sev == "HIGH":
                        high_count += 1

            if crit_count > max_crit:
                decision = "BLOCK"
                reasons.append(f"CRITICAL CVEs ({crit_count}) exceed threshold ({max_crit})")
            elif high_count > max_high:
                if decision != "BLOCK":
                    decision = "WARN"
                reasons.append(f"HIGH CVEs ({high_count}) exceed threshold ({max_high})")

    if not reasons:
        reasons.append("All vulnerability thresholds, SBOM, and signature checks passed")

    return {
        "decision": decision,
        "sbom_present": sbom_path.exists(),
        "sbom_components": sbom_components,
        "signature_bundle_present": bundle_path.exists(),
        "reasons": reasons,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Fortress CI RiskGate")
    parser.add_argument("--trivy-json", required=True, type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--max-high", type=int, default=0)
    parser.add_argument("--max-critical", type=int, default=0)
    args = parser.parse_args()

    verdict = evaluate_risk(args.trivy_json, args.sbom, args.bundle, args.max_high, args.max_critical)
    print(json.dumps(verdict, indent=2))
    return 1 if verdict["decision"] == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
