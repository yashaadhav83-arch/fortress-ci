#!/usr/bin/env python3
"""Push Fortress CI metrics to Grafana Cloud using Influx line protocol."""
import base64
import json
import os
import sys
import urllib.request
from pathlib import Path


def main() -> int:
    url = os.environ.get("GRAFANA_CLOUD_URL", "").strip()
    user = os.environ.get("GRAFANA_CLOUD_USER", "").strip()
    token = os.environ.get("GRAFANA_CLOUD_TOKEN", "").strip()
    if not (url and user and token):
        print("Grafana Cloud secrets not set; skipping metrics push.")
        return 0

    # Grafana Cloud accepts plain-text Influx line protocol on this path
    influx_url = url.replace("/api/prom/push", "/api/v1/push/influx/write")

    trivy_path = Path(sys.argv[1])
    sbom_path = Path(sys.argv[2])
    gate_allowed = int(sys.argv[3])  # 1 = ALLOW, 0 = BLOCK

    high = 0
    critical = 0
    if trivy_path.exists():
        data = json.loads(trivy_path.read_text(encoding="utf-8"))
        for result in data.get("Results") or []:
            for vuln in result.get("Vulnerabilities") or []:
                sev = vuln.get("Severity", "")
                if sev == "HIGH":
                    high += 1
                elif sev == "CRITICAL":
                    critical += 1

    sbom_components = 0
    if sbom_path.exists():
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        sbom_components = len(sbom.get("components") or sbom.get("packages") or [])

    lines = [
        f"fortress_risk_gate_allowed,service=fortress-sample value={gate_allowed}",
        f"fortress_image_vulns,service=fortress-sample,severity=HIGH value={high}",
        f"fortress_image_vulns,service=fortress-sample,severity=CRITICAL value={critical}",
        f"fortress_sbom_components,service=fortress-sample value={sbom_components}",
    ]
    payload = "\n".join(lines).encode("utf-8")

    auth = base64.b64encode(f"{user}:{token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        influx_url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "text/plain",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"Pushed metrics to Grafana Cloud (HTTP {resp.status}): {lines}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
