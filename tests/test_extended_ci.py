"""Offline integration coverage for the optional live scanner adapter."""
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ci import check, extended

ROOT = Path(__file__).resolve().parents[1]


class ExtendedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.head = self.root / "head"
        self.base = self.root / "base"
        self.feeds = self.root / "feeds"
        self.output = self.root / "reports"
        for path in (self.head, self.base, self.feeds):
            path.mkdir()
        date = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for feed in ("ghsa", "osv"):
            (self.feeds / (feed + ".purl")).write_text(
                f"# generated: {date}\npkg:npm/demo@1.0.0?severity=high&ghsa=GHSA-fixture&source={feed}\n")
        self.put_lock(self.head, "1.0.0")
        self.put_lock(self.base, "2.0.0")
        self.binary = self.root / "fake-osv"
        self.env = {**os.environ, "INPUT_EXTENDED_SCAN": "true", "INPUT_USE_GHSA": "true",
                    "INPUT_USE_OSV": "true", "INPUT_FAIL_ON_VULNERABILITIES": "true",
                    "INPUT_LICENSE_ALLOWLIST": "", "INPUT_LICENSE_SCAN": "false",
                    "INPUT_IMAGES": "", "INPUT_IMAGE_ARCHIVES": "", "INPUT_MINIMUM_SEVERITY": "any",
                    "INPUT_FAIL_ON_LICENSE_VIOLATIONS": "true", "INPUT_FAIL_ON_UNKNOWN_LICENSES": "true",
                    "GITHUB_TOKEN": "not-forwarded-fixture-token",
                    "GITHUB_OUTPUT": str(self.root / "outputs")}

    def put_lock(self, root, version):
        (root / "package-lock.json").write_text(json.dumps({
            "name": "fixture", "lockfileVersion": 3,
            "packages": {"": {"name": "fixture"}, "node_modules/demo": {"version": version}}}))

    def fake(self, entries, base_entries=None, status=1, malformed=False):
        # The scanner subprocess is not a shell; fake responses are deterministic.
        script = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
assert "GITHUB_TOKEN" not in os.environ
assert "--no-call-analysis=go" in sys.argv
assert "--no-call-analysis=rust" in sys.argv
assert Path(sys.argv[sys.argv.index("--config") + 1]).read_text() == ""
path = Path(sys.argv[sys.argv.index("--output-file") + 1])
if {malformed!r}:
    path.write_text("invalid")
else:
    data = {entries!r}
    if Path.cwd().name == "base" and {base_entries is not None!r}:
        data = {base_entries!r}
    source = "/lib/db/installed" if sys.argv[2] == "image" else str(Path.cwd() / "package-lock.json")
    path.write_text(json.dumps({{"results": [{{"source": {{"path": source}}, "packages": data}}]}}))
sys.exit({status!r})
"""
        self.binary.write_text(script)
        self.binary.chmod(0o755)

    @staticmethod
    def package(name="demo", version="1.0.0", ecosystem="npm", advisory=None, **extra):
        item = {"package": {"name": name, "version": version, "ecosystem": ecosystem,
                            "purl": f"pkg:npm/{name}@{version}"}, **extra}
        if advisory:
            item["vulnerabilities"] = [{"id": advisory, "aliases": ["GHSA-fixture"] if name == "demo" else [],
                                         "database_specific": {"severity": "HIGH"}}]
        return item

    def run_check(self, *args, expected):
        proc = subprocess.run([sys.executable, str(ROOT / "ci/check.py"),
                               "--scanner", str(ROOT / "script.sh"), "--feeds", str(self.feeds),
                               "--root", str(self.head), "--output", str(self.output),
                               "--osv-scanner", str(self.binary), *map(str, args)],
                              env=self.env, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)
        return proc

    def read(self, file):
        return json.loads((self.output / file).read_text())

    def test_union_preserves_native_and_external_findings_and_exports_inventories(self):
        self.fake([self.package(advisory="OSV-fixture"),
                   self.package(name="additional", ecosystem="Haskell", advisory="TEST-additional")])
        self.run_check(expected=1)
        native = self.read("head/vulnerability-report.json")
        combined = self.read("head/combined-report.json")
        self.assertEqual(len(native["vulnerabilities"]), 1)
        self.assertEqual(combined["summary"]["total_occurrences"], 2)
        demo = next(r for r in combined["vulnerabilities"] if r["name"] == "demo")
        self.assertEqual(len(demo["advisories"]), 1)
        self.assertIn("osv-live", demo["advisories"][0]["source"])
        self.assertEqual(len(self.read("head/osv/source/inventory.cdx.json")["components"]), 2)
        self.assertEqual(len(self.read("head/osv/source/inventory.spdx.json")["packages"]), 2)
        self.assertEqual(len(self.read("results.sarif")["runs"][0]["results"]), 2)

    def test_new_mode_includes_external_advisories(self):
        self.fake([self.package(name="external", advisory="TEST-new")], base_entries=[], status=0)
        self.run_check("--base", self.base, expected=1)
        self.assertEqual({r["name"] for r in self.read("selected-findings.json")}, {"demo", "external"})

    def test_resolved_inventory_is_also_checked_against_custom_sources(self):
        self.put_lock(self.head, "2.0.0")
        custom = self.root / "custom.purl"
        custom.write_text("pkg:npm/indirect@1.0.0?severity=high&id=LOCAL-fixture\n")
        self.env["INPUT_SOURCE"] = str(custom)
        self.fake([self.package(name="indirect")], status=0)
        self.run_check(expected=1)
        findings = self.read("selected-findings.json")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["name"], "indirect")
        self.assertEqual(findings[0]["file"], "package-lock.json")
        self.assertEqual(findings[0]["advisories"][0]["id"], "LOCAL-fixture")

    def test_license_policy_is_independent_of_vulnerability_policy(self):
        self.env.update(INPUT_LICENSE_ALLOWLIST="MIT", INPUT_FAIL_ON_VULNERABILITIES="false")
        self.fake([self.package(name="licensed", licenses=["Apache-2.0"], license_violations=["Apache-2.0"]),
                   self.package(name="unknown")])
        self.run_check(expected=1)
        self.assertEqual({r["reason"] for r in self.read("selected-license-violations.json")},
                         {"not-allowed", "unknown-license"})

    def test_license_report_only_and_unknown_opt_out(self):
        self.env.update(INPUT_LICENSE_ALLOWLIST="MIT", INPUT_FAIL_ON_VULNERABILITIES="false",
                        INPUT_FAIL_ON_LICENSE_VIOLATIONS="false", INPUT_FAIL_ON_UNKNOWN_LICENSES="false")
        self.fake([self.package(name="licensed", licenses=["Apache-2.0"], license_violations=["Apache-2.0"]),
                   self.package(name="unknown")])
        self.run_check(expected=0)
        self.assertEqual(len(self.read("selected-license-violations.json")), 1)

    def test_license_diff_excludes_existing_violation(self):
        self.put_lock(self.base, "1.0.0")
        self.env.update(INPUT_LICENSE_ALLOWLIST="MIT", INPUT_FAIL_ON_VULNERABILITIES="false")
        entries = [self.package(name="licensed", licenses=["Apache-2.0"], license_violations=["Apache-2.0"])]
        self.fake(entries, base_entries=entries)
        self.run_check("--base", self.base, expected=0)
        self.assertEqual(self.read("selected-license-violations.json"), [])

    def test_provider_failure_is_not_ignored(self):
        self.env["INPUT_FAIL_ON_VULNERABILITIES"] = "false"
        self.fake([], status=127)
        self.run_check(expected=3)
        self.assertIn("complete=false", (self.root / "outputs").read_text())

    def test_invalid_provider_report_is_not_clean(self):
        self.fake([], status=0, malformed=True)
        self.run_check(expected=3)

    def test_container_result_gates_but_has_no_fake_repository_location(self):
        self.put_lock(self.head, "2.0.0")
        self.env.update(INPUT_EXTENDED_SCAN="false", INPUT_IMAGE_ARCHIVES="image.tar")
        (self.head / "image.tar").write_bytes(b"fixture")
        self.fake([self.package(name="system", ecosystem="Alpine:v3.22", advisory="TEST-system")])
        self.run_check(expected=1)
        findings = self.read("selected-findings.json")
        self.assertEqual(findings[0]["target"], "archive:image.tar")
        self.assertEqual(self.read("results.sarif")["runs"][0]["results"], [])
        self.assertEqual(len(self.read("head/osv/archive-1/inventory.cdx.json")["components"]), 1)

    def test_container_targets_rejected_in_diff_mode(self):
        self.env["INPUT_IMAGES"] = "local-image"
        self.fake([])
        self.run_check("--base", self.base, expected=3)

    def test_threshold_preserves_reports_and_ignores_lower_severity_for_gate(self):
        self.env.update(INPUT_EXTENDED_SCAN="false", INPUT_MINIMUM_SEVERITY="critical")
        self.run_check(expected=0)
        self.assertEqual(len(self.read("selected-findings.json")), 1)
        self.assertEqual(self.read("blocking-findings.json"), [])

    def test_unknown_severity_is_conservative(self):
        row = {"advisories": [{"severity": "unknown"}]}
        with patch.dict(os.environ, {"INPUT_MINIMUM_SEVERITY": "critical"}):
            self.assertEqual(check.severity_gate([row]), [row])

    def test_distinct_ghsa_advisories_are_preserved(self):
        row = {"file": "package-lock.json", "name": "demo", "version": "1", "ecosystem": "npm"}
        findings = extended.dedup_findings([{**row, "advisories": [
            {"ghsa": "GHSA-one", "cve": "CVE-fixture"}, {"ghsa": "GHSA-two", "cve": "CVE-fixture"}]}])
        self.assertEqual(len(findings[0]["advisories"]), 2)
        self.assertEqual(len(check.sarif(findings, ".")["runs"][0]["results"]), 2)
