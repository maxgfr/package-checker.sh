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

    def test_incomplete_report_cannot_pass(self):
        with self.assertRaises(ValueError):
            compare({"incomplete": True}, {"results": []})
