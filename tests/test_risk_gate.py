#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import risk_gate


class TestRiskGate(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.trivy = self.base / "trivy.json"
        self.sbom = self.base / "sbom.cdx.json"
        self.bundle = self.base / "sbom.sigstore.json"

        self.trivy.write_text(json.dumps({"Results": []}), encoding="utf-8")
        self.sbom.write_text(json.dumps({"components": [{"name": "alpine"}]}), encoding="utf-8")
        self.bundle.write_text("valid-bundle-content", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_allow_when_all_checks_pass(self) -> None:
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=0, max_crit=0)
        self.assertEqual(verdict["decision"], "ALLOW")
        self.assertEqual(verdict["sbom_components"], 1)

    def test_warn_when_high_exceeds_threshold(self) -> None:
        self.trivy.write_text(
            json.dumps({"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}, {"Severity": "HIGH"}]}]}),
            encoding="utf-8",
        )
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=1, max_crit=0)
        self.assertEqual(verdict["decision"], "WARN")

    def test_block_when_critical_exceeds_threshold(self) -> None:
        self.trivy.write_text(
            json.dumps({"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL"}]}]}),
            encoding="utf-8",
        )
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=5, max_crit=0)
        self.assertEqual(verdict["decision"], "BLOCK")

    def test_block_when_sbom_has_zero_components(self) -> None:
        self.sbom.write_text(json.dumps({"components": []}), encoding="utf-8")
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=0, max_crit=0)
        self.assertEqual(verdict["decision"], "BLOCK")
        self.assertIn("SBOM contains zero components", verdict["reasons"])

    def test_block_when_sbom_json_is_malformed(self) -> None:
        self.sbom.write_text("{not-valid-json", encoding="utf-8")
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=0, max_crit=0)
        self.assertEqual(verdict["decision"], "BLOCK")

    def test_block_when_bundle_missing(self) -> None:
        self.bundle.unlink()
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=0, max_crit=0)
        self.assertEqual(verdict["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
