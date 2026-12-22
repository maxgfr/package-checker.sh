"""Additional lockfiles added for OSV Scanner parity."""
import json

from test_audit import AuditCase


class AdditionalFormatsTests(AuditCase):
    def test_pylock_and_named_pylock(self):
        for filename in ("pylock.toml", "pylock.dev.toml"):
            with self.subTest(filename=filename):
                content = 'lock-version = "1.0"\n[[packages]]\nname = "Demo_Pkg"\nversion = "1.2.3"\n[packages.archive]\nurl = "https://example.invalid/demo"\n'
                self.assertEqual(self.findings(filename, content, "pkg:pypi/demo-pkg@1.2.3"), {"demo-pkg@1.2.3"})
                (self.root / filename).unlink()

    def test_gems_locked(self):
        self.assertEqual(self.findings("gems.locked", "GEM\n  remote: https://rubygems.org/\n  specs:\n    demo (1.2.3)\n",
                                       "pkg:gem/demo@1.2.3"), {"demo@1.2.3"})

    def test_packages_config(self):
        text = """<?xml version="1.0"?>
<packages>
  <!-- <package id="not-a-package" version="1.2.3"/> -->
  <package version='1.2.3'
           id="Demo" targetFramework="net48" />
</packages>
"""
        self.assertEqual(self.findings("packages.config", text, "pkg:nuget/demo@1.2.3",
                                       "pkg:nuget/not-a-package@1.2.3"), {"demo@1.2.3"})

    def test_deps_json(self):
        document = {"targets": {}, "libraries": {
            "Demo/1.2.3": {"type": "package", "serviceable": True},
            "Project/1.2.3": {"type": "project"},
        }}
        self.assertEqual(self.findings("app.deps.json", json.dumps(document), "pkg:nuget/demo@1.2.3",
                                       "pkg:nuget/project@1.2.3"), {"demo@1.2.3"})
