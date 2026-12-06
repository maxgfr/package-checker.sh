"""Exercise the actual reusable workflow runner with the real shell scanner."""
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ci import check

ROOT = Path(__file__).resolve().parents[1]


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.feeds = self.root / "feeds"
        self.feeds.mkdir()
        self.head = self.root / "head"
        self.head.mkdir()
        self.base = self.root / "base"
        self.base.mkdir()
        self.output = self.root / "reports"
        date = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.write_feeds(date)
        self.env = {**os.environ, "INPUT_USE_GHSA": "true", "INPUT_USE_OSV": "true",
                    "INPUT_FAIL_ON_VULNERABILITIES": "true",
                    "INPUT_ADDITIONAL_ARGS": "", "INPUT_USE_CONFIG": "false",
                    "GITHUB_OUTPUT": str(self.root / "outputs"),
                    "GITHUB_STEP_SUMMARY": str(self.root / "summary")}
        self.put(self.head, "1.0.0")
        self.put(self.base, "2.0.0")

    def write_feeds(self, date):
        for feed, advisory in (("ghsa", "GHSA-demo-fixture-one"), ("osv", "OSV-demo-fixture-two")):
            (self.feeds / (feed + ".purl")).write_text(
                f"# generated: {date}\npkg:npm/demo@1.0.0?severity=high&id={advisory}&source={feed}\n")

    def put(self, directory, version):
        (directory / "package-lock.json").write_text(json.dumps({
            "name": "project", "lockfileVersion": 3,
            "packages": {"": {"name": "project"}, "node_modules/demo": {"version": version}},
        }))

    def run_check(self, *args, expected):
        p = subprocess.run([sys.executable, str(ROOT / "ci/check.py"),
                            "--scanner", str(ROOT / "script.sh"), "--feeds", str(self.feeds),
                            "--root", str(self.head), "--output", str(self.output), *map(str, args)],
                           env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(p.returncode, expected, p.stdout + p.stderr)
        return p

    def read(self, file):
        return json.loads((self.output / file).read_text())

    def test_full_scan_outputs_all_advisories_and_fails(self):
        self.run_check(expected=1)
        report = self.read("head/vulnerability-report.json")
        self.assertFalse(report["incomplete"])
        self.assertEqual(len(report["vulnerabilities"]), 1)
        self.assertEqual(report["coverage"]["package_checks"], 1)
        sarif = self.read("results.sarif")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        self.assertIn("complete=true", (self.root / "outputs").read_text())
        self.assertIn("Scan complete", (self.root / "summary").read_text())
        self.assertTrue((self.output / "head/vulnerability-report.csv").is_file())

    def test_report_only_keeps_findings(self):
        self.env["INPUT_FAIL_ON_VULNERABILITIES"] = "false"
        self.run_check(expected=0)
        self.assertEqual(len(self.read("selected-findings.json")), 1)

    def test_new_mode_blocks_new_findings(self):
        self.run_check("--base", self.base, expected=1)
        self.assertEqual(len(self.read("selected-findings.json")), 1)
        self.assertFalse(self.read("base/vulnerability-report.json")["vulnerabilities"])

    def test_new_mode_allows_existing_findings(self):
        self.put(self.base, "1.0.0")
        self.run_check("--base", self.base, expected=0)
        self.assertEqual(self.read("selected-findings.json"), [])
        self.assertEqual(self.read("results.sarif")["runs"][0]["results"], [])
        self.assertEqual(len(self.read("head/vulnerability-report.json")["vulnerabilities"]), 1)

    def test_incomplete_scan_always_fails(self):
        (self.feeds / "osv.purl").unlink()
        self.env["INPUT_FAIL_ON_VULNERABILITIES"] = "false"
        self.run_check(expected=3)
        self.assertIn("complete=false", (self.root / "outputs").read_text())
        self.assertFalse((self.output / "results.sarif").exists())

    def test_stale_snapshot_always_fails(self):
        self.write_feeds("2020-01-01T00:00:00Z")
        self.env["INPUT_FAIL_ON_VULNERABILITIES"] = "false"
        self.run_check(expected=3)

    def test_historical_snapshot_explicitly_allowed(self):
        self.write_feeds("2020-01-01T00:00:00Z")
        self.run_check("--max-feed-age", 0, expected=1)

    def test_cyclonedx_inventory_is_discovered(self):
        self.put(self.head, "2.0.0")
        (self.head / "generated.cdx.json").write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{"type": "library", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"}],
        }))
        self.run_check(expected=1)
        rows = self.read("head/vulnerability-report.json")["vulnerabilities"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["file"], "generated.cdx.json")

    def test_spdx_inventory_is_discovered_offline(self):
        self.put(self.head, "2.0.0")
        (self.head / "generated.spdx.json").write_text(json.dumps({
            "spdxVersion": "SPDX-2.3", "packages": [{
                "name": "demo", "versionInfo": "1.0.0", "externalRefs": [{
                    "referenceLocator": "pkg:npm/demo@1.0.0", "referenceType": "purl",
                    "referenceCategory": "PACKAGE-MANAGER",
                }],
            }],
        }))
        self.run_check(expected=1)
        rows = self.read("head/vulnerability-report.json")["vulnerabilities"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["file"], "generated.spdx.json")

    def test_clean_scan_produces_reports(self):
        self.put(self.head, "2.0.0")
        self.run_check(expected=0)
        self.assertFalse(self.read("head/vulnerability-report.json")["vulnerabilities"])

    def test_invalid_report_is_not_clean(self):
        with self.assertRaises(check.ScanError):
            check.read_report(self.root / "missing.json", 0, self.feeds, 2)
        path = self.root / "invalid.json"
        path.write_text('{"incomplete":false}')
        with self.assertRaises(check.ScanError):
            check.read_report(path, 0, self.feeds, 2)

    def test_multiline_sources_win_and_quoted_args(self):
        with patch.dict(os.environ, {"INPUT_SOURCE": "ignored.json", "INPUT_SOURCES": "first.json\nsecond file.csv\n",
                                    "INPUT_ADDITIONAL_ARGS": '--sbom "my bom.json"', "INPUT_SOURCE_FORMAT": "csv"}, clear=True):
            args = check.build_args()
            self.assertIn("second file.csv", args)
            self.assertIn("my bom.json", args)
            self.assertNotIn("ignored.json", args)

    def test_difference_matches_cve_alias_and_retains_new_advisory(self):
        common = {"file": "./package-lock.json", "ecosystem": "npm", "name": "demo", "version": "1.0"}
        base = {"vulnerabilities": [{**common, "advisories": [{"id": "A", "cve": "CVE-TEST"}]}]}
        head = {"vulnerabilities": [{**common, "advisories": [
            {"id": "B", "cve": "CVE-TEST"}, {"id": "C"}]}]}
        self.assertEqual(check.new_findings(head, base, ".")[0]["advisories"], [{"id": "C"}])


if __name__ == "__main__":
    unittest.main()
