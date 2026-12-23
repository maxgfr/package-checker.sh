from datetime import datetime, timedelta, timezone
import unittest

from ci.compare_osv import compare


class ComparisonTests(unittest.TestCase):
    def test_compare_normalizes_package_identity_and_aliases(self):
        report = {"incomplete": False, "vulnerabilities": [
            {"ecosystem": "pypi", "name": "demo-pkg", "version": "1.0",
             "advisories": [{"id": "GHSA-demo", "cve": "CVE-demo"}]},
            {"ecosystem": "npm", "name": "extra", "version": "1.0", "advisories": []},
        ]}
        osv = {"results": [{"packages": [
            {"package": {"ecosystem": "PyPI", "name": "Demo_Pkg", "version": "1.0"},
             "vulnerabilities": [{"id": "PYSEC-demo", "aliases": ["CVE-demo"]},
                                 {"id": "PYSEC-other", "aliases": []}]},
        ]}]}
        result = compare(report, osv)
        self.assertEqual(result["package_versions"]["only_osv"], 0)
        self.assertEqual(result["package_versions"]["only_package_checker"], 1)
        self.assertEqual(result["osv_package_advisories"], {"total": 2, "matched_by_id_or_alias": 1, "unmatched": 1})

    def test_only_an_advisory_the_feeds_had_time_to_get_is_missed(self):
        now = datetime(2026, 12, 22, 20, 28, tzinfo=timezone.utc)
        report = {"incomplete": False, "vulnerabilities": []}

        def result(*published):
            advisories = [{"id": f"GHSA-{i}", **({"published": p} if p else {})} for i, p in enumerate(published)]
            package = {"ecosystem": "npm", "name": "domutils", "version": "2.8.0"}
            found = compare(report, {"results": [{"packages": [{"package": package, "vulnerabilities": advisories}]}]}, now)
            self.assertEqual(found["package_versions"]["only_osv"], 1)
            return found["missed"], found["too_recent"]

        old = (now - timedelta(days=3)).isoformat()
        self.assertEqual(result("2026-12-22T18:50:56Z", "2026-12-22T19:48:52.401111262Z"), ([], ["npm/domutils/2.8.0"]))
        self.assertEqual(result("2026-12-22T18:50:56Z", old), ([{"package": "npm/domutils/2.8.0", "advisories": ["GHSA-1"]}], []))
        for unknown in ("", "yesterday", "2026-12-22T18:50:56"):
            self.assertEqual(result(unknown), ([{"package": "npm/domutils/2.8.0", "advisories": ["GHSA-0"]}], []))

    def test_incomplete_report_cannot_pass(self):
        with self.assertRaises(ValueError):
            compare({"incomplete": True}, {"results": []})
