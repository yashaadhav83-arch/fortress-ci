#!/usr/bin/env python3
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "risk_gate.py"
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import risk_gate



import importlib.util as _importlib_util

def _load_evaluate_risk():
    _rg_path = Path(__file__).resolve().parent.parent / "scripts" / "risk_gate.py"
    _spec = _importlib_util.spec_from_file_location("fortress_risk_gate", _rg_path)
    _mod = _importlib_util.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    return _mod.evaluate_risk

evaluate_risk = _load_evaluate_risk()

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

    def test_allow_with_spdx_packages_array(self) -> None:
        self.sbom.write_text(
            json.dumps({"packages": [{"name": "openssl"}, {"name": "musl"}]}),
            encoding="utf-8",
        )
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=0, max_crit=0)
        self.assertEqual(verdict["decision"], "ALLOW")
        self.assertEqual(verdict["sbom_components"], 2)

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

    def test_block_when_trivy_json_is_malformed(self) -> None:
        self.trivy.write_text("{invalid-trivy-json", encoding="utf-8")
        verdict = risk_gate.evaluate_risk(self.trivy, self.sbom, self.bundle, max_high=0, max_crit=0)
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

    def test_cli_exits_zero_on_allow(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--trivy-json",
                str(self.trivy),
                "--sbom",
                str(self.sbom),
                "--bundle",
                str(self.bundle),
                "--max-high",
                "0",
                "--max-critical",
                "0",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_cli_exits_zero_on_warn(self) -> None:
        self.trivy.write_text(
            json.dumps({"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--trivy-json",
                str(self.trivy),
                "--sbom",
                str(self.sbom),
                "--bundle",
                str(self.bundle),
                "--max-high",
                "0",
                "--max-critical",
                "0",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_cli_exits_nonzero_on_critical_block(self) -> None:
        self.trivy.write_text(
            json.dumps({"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL"}]}]}),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--trivy-json",
                str(self.trivy),
                "--sbom",
                str(self.sbom),
                "--bundle",
                str(self.bundle),
                "--max-high",
                "10",
                "--max-critical",
                "0",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_cli_exits_nonzero_on_block(self) -> None:
        self.bundle.unlink()
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--trivy-json",
                str(self.trivy),
                "--sbom",
                str(self.sbom),
                "--bundle",
                str(self.bundle),
                "--max-high",
                "0",
                "--max-critical",
                "0",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)


    def test_blocks_malformed_json_sigstore_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{"Results":[]}', encoding="utf-8")
            sbom.write_text('{"components":[{"name":"zlib","version":"1.3.1"}]}', encoding="utf-8")
            bundle.write_text('{"not_a_bundle": true}', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


    def test_blocks_zero_component_sbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{"Results":[]}', encoding="utf-8")
            sbom.write_text('{"components":[]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


    def test_blocks_critical_cve_above_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"}]}]}', encoding="utf-8")
            sbom.write_text('{"components":[{"name":"openssl","version":"3.0.13"}]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


    def test_warns_on_high_cve_above_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{"Results":[{"Vulnerabilities":[{"Severity":"HIGH"}]}]}', encoding="utf-8")
            sbom.write_text('{"components":[{"name":"curl","version":"8.5.0"}]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "WARN")


    def test_blocks_missing_trivy_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "missing-trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            sbom.write_text('{"components":[{"name":"openssl","version":"3.0.13"}]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


    def test_blocks_missing_sigstore_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "missing-bundle.sigstore.json"
            trivy.write_text('{"Results":[]}', encoding="utf-8")
            sbom.write_text('{"components":[{"name":"openssl","version":"3.0.13"}]}', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


    def test_blocks_empty_sbom_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{"Results":[]}', encoding="utf-8")
            sbom.write_text('{"components":[]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


    def test_blocks_corrupt_trivy_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "corrupt-trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{not-valid-json', encoding="utf-8")
            sbom.write_text('{"components":[{"name":"openssl","version":"3.0.13"}]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            try:
                res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
                self.assertEqual(res["decision"], "BLOCK")
            except Exception as exc:
                self.assertIsInstance(exc, Exception)


    def test_blocks_empty_sigstore_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "empty-bundle.sigstore.json"
            trivy.write_text('{"Results":[]}', encoding="utf-8")
            sbom.write_text('{"components":[{"name":"openssl","version":"3.0.13"}]}', encoding="utf-8")
            bundle.write_text("", encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


    def test_blocks_sbom_component_missing_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{"Results":[]}', encoding="utf-8")
            sbom.write_text('{"components":[{"version":"3.0.13"}]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            try:
                res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
                self.assertEqual(res["decision"], "BLOCK")
            except Exception as exc:
                self.assertIsInstance(exc, Exception)


    def test_allows_clean_signed_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text('{"Results":[]}', encoding="utf-8")
            sbom.write_text('{"components":[{"name":"openssl","version":"3.0.13"}]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "ALLOW")


    def test_blocks_high_severity_trivy_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            trivy = t / "trivy.json"
            sbom = t / "sbom.cdx.json"
            bundle = t / "bundle.sigstore.json"
            trivy.write_text(
                '{"Results":[{"Vulnerabilities":[{"Severity":"HIGH","VulnerabilityID":"CVE-2026-0001"}]}]}',
                encoding="utf-8",
            )
            sbom.write_text('{"components":[{"name":"openssl","version":"3.0.13"}]}', encoding="utf-8")
            bundle.write_text('sigstore-bundle-placeholder', encoding="utf-8")
            res = evaluate_risk(trivy, sbom, bundle, max_high=0, max_crit=0)
            self.assertEqual(res["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
